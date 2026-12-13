// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_debugger_presence_api_pair : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects two common Windows debugger-presence checks."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Security products and debuggers may query these APIs; treat as context for other behavior."
    strings:
        $signal_a = "IsDebuggerPresent" ascii nocase
        $signal_b = "CheckRemoteDebuggerPresent" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_native_debug_port_query : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects native process debug-port and debug-object queries."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Diagnostic and EDR tools may inspect debug state; verify signer and surrounding execution."
    strings:
        $signal_a = "ProcessDebugPort" ascii nocase
        $signal_b = "ProcessDebugObjectHandle" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_peb_debug_flag_probe : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects direct PEB inspection for the BeingDebugged flag."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Profilers and compatibility software can inspect process state; correlate with suspicious activity."
    strings:
        $signal_a = "BeingDebugged" ascii nocase
        $signal_b = "NtQueryInformationProcess" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_debugger_thread_hide : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a request to hide a thread from debugger inspection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Anti-cheat and test software may use thread hiding; confirm product identity and policy."
    strings:
        $signal_a = "ThreadHideFromDebugger" ascii nocase
        $signal_b = "NtSetInformationThread" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_timing_sleep_measurement : evasion_antidebug cross_platform attack_t1497_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects timing measurement paired with deliberate sleep calls."
        date = "2026-12-02"
        version = "2.0"
        severity = "informational"
        severity_weight = 0
        category = "evasion_antidebug"
        mitre_attack = "T1497.003"
        false_positive_guardrail = "Benchmarking and latency-sensitive software use timing checks; review loop behavior and context."
    strings:
        $signal_a = "QueryPerformanceCounter" ascii nocase
        $signal_b = "Sleep" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_virtual_machine_environment_checks : evasion_antidebug cross_platform attack_t1497_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects paired virtual-machine environment identification strings."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.001"
        false_positive_guardrail = "Inventory and compatibility tools detect virtual machines; require additional evasion behavior for triage."
    strings:
        $signal_a = "VMware" ascii nocase
        $signal_b = "VirtualBox" ascii nocase
            $signal_c = "IsDebuggerPresent" ascii nocase
condition:
        $signal_a and $signal_b and $signal_c
}

rule vigor_sandbox_environment_marker_checks : evasion_antidebug cross_platform attack_t1497_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects analysis environment markers paired with sandbox terminology."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.001"
        false_positive_guardrail = "Analysis frameworks and test harnesses may contain these names; inspect whether execution is gated."
    strings:
        $signal_a = "Cuckoo" ascii nocase
        $signal_b = "sandbox" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_debug_register_inspection : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects references to hardware debug registers with debug-state inspection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Debuggers and profilers inspect hardware registers; verify user intent and process target."
    strings:
        $signal_a = "DebugRegisterDR0" ascii nocase
        $signal_b = "GetThreadContext" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_debug_output_error_probe : evasion_antidebug cross_platform attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects debugger output probing paired with last-error inspection."
        date = "2026-12-02"
        version = "2.0"
        severity = "low"
        severity_weight = 25
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "This API pair appears in diagnostic software; use only as a low-confidence supporting signal."
    strings:
        $signal_a = "OutputDebugString" ascii nocase
        $signal_b = "GetLastError" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tickcount_sleep_evasion : evasion_antidebug cross_platform attack_t1497_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects elapsed-time checks around a sleep interval."
        date = "2026-12-02"
        version = "2.0"
        severity = "informational"
        severity_weight = 0
        category = "evasion_antidebug"
        mitre_attack = "T1497.003"
        false_positive_guardrail = "Games, schedulers, and benchmarks use elapsed-time checks; inspect conditional behavior."
    strings:
        $signal_a = "GetTickCount" ascii nocase
        $signal_b = "Sleep" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_tracer_pid_check : evasion_antidebug linux attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Linux tracer process inspection via proc status fields."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Profilers and self-diagnostics detect tracing; confirm whether behavior changes under a debugger."
    strings:
        $signal_a = "TracerPid" ascii nocase
        $signal_b = "/proc/self/status" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_macos_debugger_sysctl_check : evasion_antidebug macos attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects macOS process tracing checks through sysctl flags."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Crash reporting and diagnostic software may query tracing state; review related execution branches."
    strings:
        $signal_a = "P_TRACED" ascii nocase
        $signal_b = "sysctl" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_native_debug_flags_query : evasion_antidebug windows attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs process debug flags with native process information queries."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Debuggers and crash handlers query flags; inspect execution branches."
    strings:
        $signal_a = "ProcessDebugFlags" ascii nocase
        $signal_b = "NtQueryInformationProcess" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_debug_object_remove : evasion_antidebug windows attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs debug object creation with process debugger removal."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Debugging frameworks may detach sessions; verify authorized caller."
    strings:
        $signal_a = "NtCreateDebugObject" ascii nocase
        $signal_b = "NtRemoveProcessDebug" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_firmware_vm_identifier : evasion_antidebug windows attack_t1497_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs firmware table inspection with a virtual machine vendor marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.001"
        false_positive_guardrail = "Hardware inventory probes firmware; inspect whether execution is gated."
    strings:
        $signal_a = "GetSystemFirmwareTable" ascii nocase
        $signal_b = "VBOX" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_dmi_vm_product : evasion_antidebug linux attack_t1497_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Linux DMI product lookup with a virtual machine identifier."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.001"
        false_positive_guardrail = "Inventory tools detect virtualization; verify why the result is consumed."
    strings:
        $signal_a = "/sys/class/dmi/id/product_name" ascii nocase
        $signal_b = "VirtualBox" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_native_delay_timestamp : evasion_antidebug windows attack_t1497_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs native execution delay with timestamp counter inspection."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.003"
        false_positive_guardrail = "Performance tools measure delays; inspect timing-dependent execution decisions."
    strings:
        $signal_a = "NtDelayExecution" ascii nocase
        $signal_b = "__rdtsc" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_etw_event_write_patch : evasion_antidebug windows attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ETW event writing with executable memory protection changes."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Instrumentation may hook ETW; verify signer and whether telemetry is suppressed."
    strings:
        $signal_a = "EtwEventWrite" ascii nocase
        $signal_b = "VirtualProtect" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_defender_realtime_disable : evasion_antidebug windows attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Defender policy mutation with real-time monitoring disablement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Approved troubleshooting can change protection; inspect value and restoration policy."
    strings:
        $signal_a = "Set-MpPreference" ascii nocase
        $signal_b = "-DisableRealtimeMonitoring" ascii nocase
            $signal_c = "$true" ascii nocase
condition:
        $signal_a and $signal_b and $signal_c
}

rule vigor_security_eventlog_clear : evasion_antidebug windows attack_t1070_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs event log clearing with the security channel."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1070.001"
        false_positive_guardrail = "Lab resets may clear logs; verify change approval and retained audit copies."
    strings:
        $signal_a = "wevtutil cl" ascii nocase
        $signal_b = "Security" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_vm_service_registry_probe : evasion_antidebug windows attack_t1497_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs registry service inspection with a VM tools service."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1497.001"
        false_positive_guardrail = "Compatibility tools inspect VM services; check whether payload execution is gated."
    strings:
        $signal_a = "RegOpenKeyEx" ascii nocase
        $signal_b = "VBoxService" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ptrace_traceme_probe : evasion_antidebug linux attack_t1622 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ptrace self-tracing with trace-request constants."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1622"
        false_positive_guardrail = "Debuggers and self-tests use ptrace; inspect the response to tracing failures."
    strings:
        $signal_a = "PTRACE_TRACEME" ascii nocase
        $signal_b = "ptrace(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_extract_path_traversal : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive traversal markers with bulk extraction logic."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Archive extraction libraries can be used safely; verify normalized paths stay inside the destination."
    strings:
        $signal_a = "Zip Slip" ascii nocase
        $signal_b = "extractall(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_symlink_escape : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive symlink metadata with extraction behavior."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Backup and package tools preserve symlinks; verify link targets remain within the extraction root."
    strings:
        $signal_a = "stat.S_IFLNK" ascii nocase
        $signal_b = "external_attr >> 16" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_link_target_escape : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs TAR link entries with archive extraction calls."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "System restore tools extract links legitimately; verify link resolution and destination boundaries."
    strings:
        $signal_a = "TarInfo.LNKTYPE" ascii nocase
        $signal_b = "extractall(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_duplicate_filename_conflict : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs duplicate archive entry handling with filename lookup."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Reproducible package tooling may preserve duplicates; inspect which entry is selected during extraction."
    strings:
        $signal_a = "duplicate entry name" ascii nocase
        $signal_b = "ZipInfo(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_nested_archive_recursion : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs nested-archive processing with recursive ZIP opening."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Document processors may recurse into archives; enforce depth and size limits."
    strings:
        $signal_a = "nested archive depth" ascii nocase
        $signal_b = "zipfile.ZipFile(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_trailing_data_polyglot : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP directory parsing with appended trailing payload data."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Self-extracting installers may append data; validate offsets and signed package boundaries."
    strings:
        $signal_a = "end of central directory" ascii nocase
        $signal_b = "appended payload bytes" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gzip_concatenated_member_chain : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs GZIP member parsing with multiple-member handling."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Compression libraries support concatenated streams; verify downstream content handling."
    strings:
        $signal_a = "GzipFile" ascii nocase
        $signal_b = "multiple members detected" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_comment_hidden_content : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP comment parsing with post-extraction execution context."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Package metadata can contain comments; inspect whether comment content is treated as a command."
    strings:
        $signal_a = "ZipInfo.comment" ascii nocase
        $signal_b = "execute after extraction" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_iso9660_hidden_track_data : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs optical-disc filesystem parsing with hidden-session data access."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Disc imaging utilities inspect multiple sessions; verify mounted source and extracted file paths."
    strings:
        $signal_a = "ISO9660" ascii nocase
        $signal_b = "hidden session data" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_size_ratio_guard_bypass : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive size accounting with an explicit compression-ratio comparison."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Archive validators calculate ratios legitimately; verify that limits fail closed before extraction."
    strings:
        $signal_a = "uncompressed_size" ascii nocase
        $signal_b = "compression_ratio >" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_local_central_header_mismatch : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP local-header parsing with central-directory comparison."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Forensic parsers compare ZIP structures; validate bounds before consuming entry data."
    strings:
        $signal_a = "local file header" ascii nocase
        $signal_b = "central directory mismatch" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_unicode_path_normalization : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive Unicode filename normalization with extraction."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Cross-platform package tools normalize paths; verify canonicalized paths before writing."
    strings:
        $signal_a = "Unicode normalization" ascii nocase
        $signal_b = "archive filename" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_sevenzip_encrypted_headers : evasion_antidebug cross_platform attack_t1027_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs password-protected 7-Zip creation with encrypted filenames."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.013"
        false_positive_guardrail = "Encrypted backups use both options; verify archive origin and inspect content through an approved workflow."
    strings:
        $signal_a = "7z a -p" ascii nocase
        $signal_b = "-mhe=on" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_unrar_password_silent_extract : evasion_antidebug cross_platform attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs password-supplied RAR extraction with suppressed output."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1140"
        false_positive_guardrail = "Automated restores may suppress output; verify archive source, destination, and subsequent actions."
    strings:
        $signal_a = "unrar x -p" ascii nocase
        $signal_b = "-inul" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_startup_parent_traversal : evasion_antidebug windows attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an archive parent-traversal startup path with a script extension."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Forensic datasets may record unsafe paths; reject traversal before extraction and verify destination confinement."
    strings:
        $signal_a = "../AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/" ascii nocase
        $signal_b = ".vbs" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_absolute_cron_member : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cron member paths with absolute-name archive handling."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "System backups preserve absolute paths; verify extraction destination and scheduled job ownership."
    strings:
        $signal_a = "/etc/cron.d/" ascii nocase
        $signal_b = "--absolute-names" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_ntfs_stream_script_member : evasion_antidebug windows attack_t1564_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a script in an NTFS alternate stream with an archive-entry reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1564.004"
        false_positive_guardrail = "Security tooling may document stream names; reject alternate-stream extraction unless explicitly approved."
    strings:
        $signal_a = "invoice.pdf:stage.ps1" ascii nocase
        $signal_b = "ZipEntry" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_double_extension_executable : evasion_antidebug windows attack_t1036_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a document-looking double-extension executable with an archive entry."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1036.007"
        false_positive_guardrail = "Training archives may include deceptive names; inspect true file type and signed publisher before opening."
    strings:
        $signal_a = "report.pdf.exe" ascii nocase
        $signal_b = "ZipEntry" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_sevenzip_sfx_run_program : evasion_antidebug windows attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a 7-Zip SFX configuration marker with an execution directive."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Software installers use SFX configuration; verify package signer and configured program."
    strings:
        $signal_a = ";!@Install@!UTF-8!" ascii nocase
        $signal_b = "RunProgram=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rar_sfx_silent_setup : evasion_antidebug windows attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a self-extracting setup directive with silent execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Signed installers may run silently; inspect SFX provenance and setup target."
    strings:
        $signal_a = "Setup=" ascii nocase
        $signal_b = "Silent=1" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_symlink_preload_target : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP permission metadata with the system loader preload path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Backup parsers may inspect these paths; verify symlink resolution and prevent writes outside the extraction root."
    strings:
        $signal_a = "ZipInfo.external_attr" ascii nocase
        $signal_b = "/etc/ld.so.preload" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_checkpoint_command_exec : evasion_antidebug linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs TAR checkpoint command execution with an enabled checkpoint interval."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Backup scripts use checkpoint callbacks; verify command ownership and argument provenance."
    strings:
        $signal_a = "--checkpoint-action=exec=" ascii nocase
        $signal_b = "--checkpoint=1" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_unzip_profile_overwrite : evasion_antidebug linux attack_t1546_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs forced archive overwrite with shell profile deployment."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1546.004"
        false_positive_guardrail = "Package installation can deploy profiles; verify package signature and extracted commands."
    strings:
        $signal_a = "unzip -o" ascii nocase
        $signal_b = "/etc/profile.d/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_split_zip_volume_extract : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive extraction with a split ZIP volume suffix."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Large legitimate transfers use split volumes; inspect the reassembled content and complete volume set."
    strings:
        $signal_a = "7z x" ascii nocase
        $signal_b = ".zip.001" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_cloudtrail_stop_logging : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs CloudTrail logging shutdown with an explicit trail selector."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Maintenance can stop a trail; verify approved change and continued audit coverage."
    strings:
        $signal_a = "aws cloudtrail stop-logging" ascii nocase
        $signal_b = "--name" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_guardduty_detector_disable : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs GuardDuty detector updates with explicit disablement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Cloud security testing may disable detectors; verify authorization and automatic restoration."
    strings:
        $signal_a = "aws guardduty update-detector" ascii nocase
        $signal_b = "--no-enable" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_audit_exempt_members : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cloud audit configuration with exemptions for principals."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Audit policy administration can exempt service accounts; verify scope and independent audit retention."
    strings:
        $signal_a = "auditConfigs" ascii nocase
        $signal_b = "exemptedMembers" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rar_encrypted_self_extractor : evasion_antidebug cross_platform attack_t1027_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs RAR self-extractor creation with a quoted header-encryption password option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.013"
        false_positive_guardrail = "Encrypted distribution packages use SFX; verify package signer and inspect decrypted contents safely."
    strings:
        $signal_a = "rar a -sfx" ascii nocase
        $signal_b = "-hp\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_unicode_extra_cron_traversal : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP extra-field manipulation with a parent-traversal cron destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Archive security tests may record traversal; validate canonical paths before any extraction."
    strings:
        $signal_a = "ZipInfo.extra" ascii nocase
        $signal_b = "../etc/cron.d/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_backslash_system_traversal : evasion_antidebug windows attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a ZIP archive entry reference with backslash traversal into the system directory."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Forensic records may contain unsafe names; enforce destination confinement after Windows normalization."
    strings:
        $signal_a = "ZipArchiveEntry" ascii nocase
        $signal_b = "..\\..\\Windows\\System32\\" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_pax_loader_path_override : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs TAR PAX path override metadata with the system loader preload file."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "System restores can include this file; validate effective PAX paths and require approved destinations."
    strings:
        $signal_a = "pax_headers[\"path\"]" ascii nocase
        $signal_b = "/etc/ld.so.preload" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_hardlink_root_authorized_keys : evasion_antidebug linux attack_t1098_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs TAR link-target mutation with the root SSH authorization file."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1098.004"
        false_positive_guardrail = "Backups preserve links and SSH configuration; reject links escaping the approved restore root."
    strings:
        $signal_a = "TarInfo.linkname" ascii nocase
        $signal_b = "/root/.ssh/authorized_keys" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_transform_service_destination : evasion_antidebug linux attack_t1543_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive filename transformation with system service deployment paths."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1543.002"
        false_positive_guardrail = "Packaging may transform service paths; verify transformed destinations and signed unit ownership."
    strings:
        $signal_a = "--transform=" ascii nocase
        $signal_b = "/etc/systemd/system/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_sevenzip_stdout_powershell_pipe : evasion_antidebug windows attack_t1059_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs 7-Zip extraction to standard output with a PowerShell input pipe."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1059.001"
        false_positive_guardrail = "Bootstrap scripts can stream trusted content; verify archive provenance and review the extracted script."
    strings:
        $signal_a = "7z x -so" ascii nocase
        $signal_b = "| powershell -" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_unzip_stdout_bash_pipe : evasion_antidebug linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP member output with a Bash interpreter pipe."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Installers may stream scripts from archives; validate signatures and inspect content before execution."
    strings:
        $signal_a = "unzip -p" ascii nocase
        $signal_b = "| bash" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cabinet_startup_destination : evasion_antidebug windows attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cabinet extraction destination selection with a startup folder path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Managed deployment can install startup items; verify cabinet source and approved startup entries."
    strings:
        $signal_a = "cabextract -d" ascii nocase
        $signal_b = "Start Menu/Programs/Startup/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rar_sfx_temporary_setup : evasion_antidebug windows attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a self-extracting setup directive with temporary extraction mode."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Self-extracting installers use temporary mode; verify signed package provenance and setup commands."
    strings:
        $signal_a = "Setup=" ascii nocase
        $signal_b = "TempMode" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jar_boot_classpath_agent : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a JAR boot classpath override with a premain agent entry point."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Java monitoring agents use these manifest fields; verify agent publisher and boot classpath contents."
    strings:
        $signal_a = "Boot-Class-Path:" ascii nocase
        $signal_b = "Premain-Class:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_archive_startup_overwrite : evasion_antidebug windows attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs forced PowerShell archive extraction with a startup destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Enterprise deployment may install startup scripts; verify archive integrity and destination ownership."
    strings:
        $signal_a = "Expand-Archive -Force" ascii nocase
        $signal_b = "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_cloudtrail_trail_delete : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs CloudTrail trail deletion with explicit trail selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Trail retirement may be authorized; verify change approval and retained independent audit coverage."
    strings:
        $signal_a = "aws cloudtrail delete-trail" ascii nocase
        $signal_b = "--name" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_config_recorder_stop : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs AWS Config recording shutdown with a named recorder."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Account maintenance may stop recorders; verify approval, retained history, and automatic restoration."
    strings:
        $signal_a = "aws configservice stop-configuration-recorder" ascii nocase
        $signal_b = "--configuration-recorder-name" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_imds_token_requirement_relax : evasion_antidebug cross_platform attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs EC2 metadata policy mutation with optional token enforcement."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Legacy workload migration may allow older metadata access; verify exception scope and expiration."
    strings:
        $signal_a = "aws ec2 modify-instance-metadata-options" ascii nocase
        $signal_b = "--http-tokens optional" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_azure_diagnostic_setting_delete : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs diagnostic setting deletion with explicit resource selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Resource retirement removes diagnostics; verify approved lifecycle changes and alternate log retention."
    strings:
        $signal_a = "az monitor diagnostic-settings delete" ascii nocase
        $signal_b = "--resource" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_logging_sink_delete : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cloud log-sink deletion with explicit project scope."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Logging migrations retire sinks; verify replacement exports and retained audit history."
    strings:
        $signal_a = "gcloud logging sinks delete" ascii nocase
        $signal_b = "--project" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_audit_policy_none : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the Kubernetes audit policy API with disabled event recording."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Audit policies may exclude noisy resources; inspect rule order, resource scope, and remaining coverage."
    strings:
        $signal_a = "apiVersion: audit.k8s.io/v1" ascii nocase
        $signal_b = "level: None" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_archive_comment_script_stage : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive-comment metadata inspection with an encoded script launch marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Installers may use comments for metadata; inspect the member list and validate any referenced script source."
    strings:
        $signal_a = "ZipFile.Comment" ascii nocase
        $signal_b = "powershell -EncodedCommand" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_encrypted_hidden_member_policy : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive member encryption metadata with hidden-header encryption configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Backup archives can encrypt headers and members; verify source, key handling, and the declared file inventory."
    strings:
        $signal_a = "ZipArchiveEntry.EncryptionAlgorithm" ascii nocase
        $signal_b = "HeaderEncryption = true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_unicode_normalization_path_escape : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Unicode path normalization with a parent-relative application-data destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Cross-platform archive tools normalize names differently; canonicalize paths before writing any member."
    strings:
        $signal_a = "UnicodePathExtraField" ascii nocase
        $signal_b = "../ProgramData/Startup/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_symlink_cron_destination : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP symbolic-link metadata with a scheduled-job directory destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Linux package archives can preserve symlinks; reject link targets escaping the approved extraction root."
    strings:
        $signal_a = "ZipInfo.create_system = 3" ascii nocase
        $signal_b = "/etc/cron.hourly/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_linker_preload_target : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs TAR hard-link metadata with the dynamic-loader preload configuration path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "System backups can preserve hard links; validate link targets and prevent writes outside the restore root."
    strings:
        $signal_a = "tarfile.LNKTYPE" ascii nocase
        $signal_b = "/etc/ld.so.preload" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gzip_concatenated_script_member : evasion_antidebug cross_platform attack_t1027_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs concatenated gzip-member processing with direct script-content decoding."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.013"
        false_positive_guardrail = "Compression libraries legitimately support multiple members; inspect decoded content and archive provenance."
    strings:
        $signal_a = "GZIPInputStream.readAllBytes()" ascii nocase
        $signal_b = "concatenated member payload" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_streamed_member_shell_dispatch : evasion_antidebug linux attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs archive-member streaming with shell process creation from the same script path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Package managers stream trusted hooks; verify package signatures and ensure extracted content is reviewed."
    strings:
        $signal_a = "archive.open(member_name)" ascii nocase
        $signal_b = "subprocess.Popen([\"/bin/sh\", \"-c\"]" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_iso9660_boot_catalog_hidden_image : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs optical boot-catalog parsing with hidden-session image selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Disc authoring tools inspect boot catalogs; verify image provenance and do not auto-launch selected content."
    strings:
        $signal_a = "ElToritoBootCatalog" ascii nocase
        $signal_b = "select_hidden_session_image" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rar_data_header_encryption_switch : evasion_antidebug cross_platform attack_t1027_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs RAR data-header encryption configuration with a password-protected archive command."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "evasion_antidebug"
        mitre_attack = "T1027.013"
        false_positive_guardrail = "Encrypted archives are common for confidential transfers; verify the sender, destination, and password channel."
    strings:
        $signal_a = "rar a -hp" ascii nocase
        $signal_b = "-mhdf" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zip_ntfs_alternate_stream_member : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs NTFS alternate-stream member notation with a script-bearing archive entry."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Backup tools preserve alternate streams; inspect the canonical destination and quarantine unexpected script members."
    strings:
        $signal_a = "ZipEntry.ExternalAttributes" ascii nocase
        $signal_b = "document.docx:payload.vbs" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_conflicting_local_central_names : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ZIP local-header and central-directory name comparison with a conflicting path marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Archive validators compare both filename records; reject disagreement before extraction."
    strings:
        $signal_a = "LocalHeader.FileName != CentralDirectory.FileName" ascii nocase
        $signal_b = "canonical member path mismatch" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_tar_pax_sparse_payload_path_override : evasion_antidebug cross_platform attack_t1027_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PAX sparse-file metadata with an overridden executable destination path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1027.015"
        false_positive_guardrail = "Sparse archives support legitimate large files; inspect effective PAX metadata and enforce destination policy."
    strings:
        $signal_a = "GNU.sparse.map" ascii nocase
        $signal_b = "path=/usr/local/bin/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubelet_audit_webhook_sink_disable : evasion_antidebug linux attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a kubelet audit webhook configuration with a disabled audit output destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Node operators can redirect audit output during testing; verify retained logs and approved policy changes."
    strings:
        $signal_a = "--audit-webhook-config-file=" ascii nocase
        $signal_b = "audit-log-path=/dev/null" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cloudtrail_org_event_selector_exclusion : evasion_antidebug cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs organization trail event-selector mutation with explicit management-event exclusion."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Cost and privacy tuning may narrow event selectors; verify required control-plane events remain captured."
    strings:
        $signal_a = "aws cloudtrail put-event-selectors" ascii nocase
        $signal_b = "ExcludeManagementEventSources=true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_seccomp_profile_unconfined_override : evasion_antidebug linux attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an unconfined Kubernetes seccomp profile with a per-container security-context override."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "evasion_antidebug"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Node debugging can relax syscall filtering; verify the workload is isolated and policy is restored."
    strings:
        $signal_a = "seccompProfile: { type: Unconfined }" ascii nocase
        $signal_b = "securityContext:" ascii nocase
    condition:
        $signal_a and $signal_b
}
