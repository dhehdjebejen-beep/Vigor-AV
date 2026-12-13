// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_remote_allocate_write_thread : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects remote process allocation, memory writing, and thread creation APIs."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Debuggers and profilers use remote memory APIs; inspect the target, signer, and call chain."
    strings:
        $signal_a = "VirtualAllocEx" ascii nocase
        $signal_b = "WriteProcessMemory" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_remote_write_create_thread : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects remote memory writes paired with remote thread creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Authorized instrumentation can create remote threads; confirm the target process and tool identity."
    strings:
        $signal_a = "WriteProcessMemory" ascii nocase
        $signal_b = "CreateRemoteThread" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_remote_apc_queueing : injection_techniques windows attack_t1055_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects APC queueing combined with remote process access."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.004"
        false_positive_guardrail = "Debugging and compatibility tools may queue APCs; validate the process pair and signer."
    strings:
        $signal_a = "QueueUserAPC" ascii nocase
        $signal_b = "OpenProcess" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_thread_context_hijack : injection_techniques windows attack_t1055_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects thread context manipulation paired with suspend and resume calls."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.003"
        false_positive_guardrail = "Debuggers routinely manipulate thread contexts; confirm the user initiated a debugging session."
    strings:
        $signal_a = "SetThreadContext" ascii nocase
        $signal_b = "SuspendThread" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_native_remote_thread_creation : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects native remote-thread creation with process handle access."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Endpoint instrumentation may use native thread APIs; check the signed module and target."
    strings:
        $signal_a = "NtCreateThreadEx" ascii nocase
        $signal_b = "PROCESS_VM_WRITE" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_section_map_remote_process : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects section mapping combined with remote process access rights."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Compatibility layers and debuggers can map sections remotely; inspect source and destination process."
    strings:
        $signal_a = "NtMapViewOfSection" ascii nocase
        $signal_b = "PROCESS_VM_OPERATION" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_user_thread_remote_rtl : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects RtlCreateUserThread paired with a remote process reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Profiling and test harnesses may create remote threads; verify expected software behavior."
    strings:
        $signal_a = "RtlCreateUserThread" ascii nocase
        $signal_b = "OpenProcess" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_process_hollowing_unmap_allocate : injection_techniques windows attack_t1055_012 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects image unmapping paired with remote memory allocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055.012"
        false_positive_guardrail = "Advanced debuggers and compatibility tooling can unmap images; validate the process lineage."
    strings:
        $signal_a = "NtUnmapViewOfSection" ascii nocase
        $signal_b = "VirtualAllocEx" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_remote_protection_change_write : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects remote memory protection changes paired with memory writes."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Memory inspection and instrumentation tools may alter page protections; check signer and target."
    strings:
        $signal_a = "VirtualProtectEx" ascii nocase
        $signal_b = "WriteProcessMemory" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_thread_hide_and_context_change : injection_techniques windows attack_t1055_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a thread hidden from inspection alongside context manipulation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.003"
        false_positive_guardrail = "Debugging frameworks can adjust these settings; confirm a documented diagnostic session."
    strings:
        $signal_a = "ThreadHideFromDebugger" ascii nocase
        $signal_b = "SetThreadContext" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_process_memory_read_lsass : injection_techniques windows attack_t1003_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects process memory reads paired with a sensitive process name."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1003.001"
        false_positive_guardrail = "EDR and diagnostics products inspect protected processes; verify signer, access rights, and policy."
    strings:
        $signal_a = "ReadProcessMemory" ascii nocase
        $signal_b = "lsass.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_remote_module_load_pair : injection_techniques windows attack_t1055_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects remote memory writing paired with module loading APIs."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.001"
        false_positive_guardrail = "Remote debugging and instrumentation may load modules; validate target, module path, and signer."
    strings:
        $signal_a = "WriteProcessMemory" ascii nocase
        $signal_b = "LoadLibraryA" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_native_apc_remote_queue : injection_techniques windows attack_t1055_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs native APC queueing with remote thread access."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055.004"
        false_positive_guardrail = "Instrumentation may queue APCs; inspect the target thread and callback origin."
    strings:
        $signal_a = "NtQueueApcThread" ascii nocase
        $signal_b = "OpenThread" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_thread_resume_context : injection_techniques windows attack_t1055_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs native thread context modification with thread resumption."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.003"
        false_positive_guardrail = "Debuggers manipulate contexts; verify an authorized debugging session."
    strings:
        $signal_a = "NtSetContextThread" ascii nocase
        $signal_b = "NtResumeThread" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_suspended_process_unmap : injection_techniques windows attack_t1055_012 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs suspended process creation with native image unmapping."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055.012"
        false_positive_guardrail = "Compatibility tools may replace images; verify signed tool and process lineage."
    strings:
        $signal_a = "CREATE_SUSPENDED" ascii nocase
        $signal_b = "NtUnmapViewOfSection" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_reflective_dll_loader : injection_techniques windows attack_t1055_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs reflective DLL loading with import resolution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.001"
        false_positive_guardrail = "Security research can use reflective loading; review library origin and target."
    strings:
        $signal_a = "ReflectiveLoader" ascii nocase
        $signal_b = "GetProcAddress" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_native_section_remote_map : injection_techniques windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs native section creation with section view mapping."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055"
        false_positive_guardrail = "Shared memory software uses these APIs; verify remote mapping and permissions."
    strings:
        $signal_a = "NtCreateSection" ascii nocase
        $signal_b = "NtMapViewOfSection" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_setwindowhook_remote_library : injection_techniques windows attack_t1055_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs global Windows hooks with a library loader reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.001"
        false_positive_guardrail = "Accessibility and input software use hooks; verify signer and hook scope."
    strings:
        $signal_a = "SetWindowsHookEx" ascii nocase
        $signal_b = "LoadLibraryW" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_native_memory_write_thread : injection_techniques windows attack_t1055_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs native process memory writes with thread creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055.002"
        false_positive_guardrail = "Profilers and endpoint tools can inject code; inspect process pair and module."
    strings:
        $signal_a = "NtWriteVirtualMemory" ascii nocase
        $signal_b = "NtCreateThreadEx" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_transactional_image_section : injection_techniques windows attack_t1055_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs transactional file creation with image section creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "injection_techniques"
        mitre_attack = "T1055.013"
        false_positive_guardrail = "Transactional software can map images; inspect rollback and process creation behavior."
    strings:
        $signal_a = "CreateFileTransacted" ascii nocase
        $signal_b = "SEC_IMAGE" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_remote_dll_unicode_path : injection_techniques windows attack_t1055_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs remote memory writes with Unicode library loading."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.001"
        false_positive_guardrail = "Remote instrumentation may load libraries; verify path and target process."
    strings:
        $signal_a = "WriteProcessMemory" ascii nocase
        $signal_b = "LoadLibraryW" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}

rule vigor_extra_window_memory_write : injection_techniques windows attack_t1055_011 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs window extra-memory modification with remote process writes."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "injection_techniques"
        mitre_attack = "T1055.011"
        false_positive_guardrail = "UI automation may inspect windows; verify pointer target and calling module."
    strings:
        $signal_a = "SetWindowLongPtr" ascii nocase
        $signal_b = "WriteProcessMemory" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $signal_a and $signal_b and $pe_header at 0
}
