// Phase 2.3 correlated byte indicators; review contextual guardrails.

rule vigor_shellcode_x64_peb_ror13 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and ROR13 additive hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and ROR13 additive hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { C1 CF 0D 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_peb_ror7 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and ROR7 additive hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and ROR7 additive hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { C1 CF 07 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_peb_rol5 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and rotate-left XOR hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and rotate-left XOR hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { C1 C7 05 31 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_peb_crc32 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and byte-wise CRC32 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and byte-wise CRC32 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { F2 0F 38 F0 F8 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_peb_djb2 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and multiply-by-33 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and multiply-by-33 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { 6B FF 21 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_peb_fnv1a : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and FNV-prime multiply hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and FNV-prime multiply hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { 31 C7 69 FF 93 01 00 01 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_ror13 : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and ROR13 additive hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and ROR13 additive hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { C1 CF 0D 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_ror7 : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and ROR7 additive hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and ROR7 additive hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { C1 CF 07 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_rol7 : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and rotate-left XOR hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and rotate-left XOR hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { C1 C7 07 31 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_crc32 : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and byte-wise CRC32 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and byte-wise CRC32 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { F2 0F 38 F0 F8 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_djb2 : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and multiply-by-33 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and multiply-by-33 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { 6B FF 21 01 C7 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_peb_fnv1a : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and FNV-prime multiply hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and FNV-prime multiply hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { 31 C7 69 FF 93 01 00 01 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_syscall_exports : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, PE32+ export lookup, and a direct system-call stub; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, PE32+ export lookup, and a direct system-call stub. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_rip_export_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates RIP-relative page discovery, export lookup, and ROR13 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for RIP-relative page discovery, export lookup, and ROR13 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 48 8D 35 ?? ?? ?? ?? 48 81 E6 00 F0 FF FF }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { C1 C8 0D 03 06 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_fnstenv_export_hash : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates FPU environment address discovery, export lookup, and hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for FPU environment address discovery, export lookup, and hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { D9 EE D9 74 24 F4 5E }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { C1 C8 0D 03 06 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_callpop_export_hash : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Call/pop page discovery, export lookup, and ROR7 hashing; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for Call/pop page discovery, export lookup, and ROR7 hashing. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { E8 00 00 00 00 5E 81 E6 00 F0 FF FF }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { C1 C8 07 03 06 [0-4] 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x64_stack_library_resolver : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list walking, export lookup, and a stack-built core-library name; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for PEB access, export lookup, and a stack-built core-library name. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 [0-8] 48 8B 40 18 [0-8] 48 8B 70 20 }
        $signal_1 = { 8B 50 3C 48 01 C2 8B 92 88 00 00 00 }
        $signal_2 = { 48 B8 6B 65 72 6E 65 6C 33 32 50 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_shellcode_x86_stack_library_resolver : shellcode_x64 windows x86 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates 32-bit PEB loader-list walking, export lookup, and stack-built core-library fragments; a static resolver indicator."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly and buffer provenance for 32-bit PEB access, export lookup, and stack-built core-library fragments. Packers, compatibility loaders, and authorized research can share these fragments; byte co-occurrence does not establish execution."
    strings:
        $signal_0 = { 64 A1 30 00 00 00 [0-8] 8B 40 0C [0-8] 8B 70 14 }
        $signal_1 = { 8B 50 3C 01 C2 8B 52 78 01 C2 }
        $signal_2 = { 68 33 32 00 00 68 6B 65 72 6E }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-eight correlated signatures; review the contextual guardrails.

rule vigor_x64_syscall_stub_number_scan : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 system-call stub framing with syscall-number table scanning fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Inspect surrounding control flow and buffer provenance; security instrumentation and syscall research may contain these fragments."
    strings:
        $signal_0 = { 4C 8B D1 B8 00 00 00 00 0F 05 C3 }
        $signal_1 = { 48 83 F8 20 75 08 8B 04 81 }
        $signal_2 = { 48 8B 0C C1 48 85 C9 74 06 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_indirect_syscall_context_swap : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs syscall dispatch with saved-register and return-context manipulation fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review instruction boundaries and call provenance; debuggers and low-level runtime tests may include syscall stubs."
    strings:
        $signal_0 = { 49 89 CA 4C 8B D1 B8 01 00 00 00 0F 05 }
        $signal_1 = { 48 83 C4 28 5B 5D C3 90 90 90 }
        $signal_2 = { 4C 89 D0 48 83 C4 20 5F C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_rip_relative_api_pointer_walk : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates RIP-relative pointer discovery with indirect export-call fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble the surrounding bytes and validate buffer provenance; compilers and loaders emit RIP-relative references."
    strings:
        $signal_0 = { 48 8D 0D 11 22 33 44 48 85 C9 74 05 }
        $signal_1 = { 48 8B 49 18 48 8B 51 20 48 85 D2 }
        $signal_2 = { FF 52 10 48 85 C0 74 07 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_stack_api_name_reconstruction : shellcode_x64 windows x64 attack_t1027_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs stack-built string fragments with pointer-based lookup and indirect-call markers."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.009"
        false_positive_guardrail = "Confirm that the fragments are adjacent in decoded program logic; compilers and test harnesses use stack string buffers."
    strings:
        $signal_0 = { 48 83 EC 20 C7 04 24 41 70 69 00 }
        $signal_1 = { 48 8D 4C 24 04 E8 10 20 30 40 }
        $signal_2 = { 48 8B 40 18 FF D0 48 83 C4 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_module_list_name_compare : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB loader-list traversal with module-name comparison and export lookup fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review architecture and instruction flow; debuggers, packers, and compatibility runtimes can inspect loader structures."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 48 8B 40 18 }
        $signal_1 = { 48 8B 70 20 48 8B 46 50 48 85 C0 }
        $signal_2 = { 8B 42 3C 48 01 D0 8B 48 78 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_call_pop_instruction_pointer : shellcode_x64 windows x64 attack_t1027_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs call-pop address discovery with position-independent pointer adjustment fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.009"
        false_positive_guardrail = "Inspect control-flow boundaries and buffer origin; position-independent libraries can use call-pop address discovery."
    strings:
        $signal_0 = { E8 00 00 00 00 5B 48 83 C3 10 }
        $signal_1 = { 48 81 C3 20 00 00 00 48 85 DB }
        $signal_2 = { 48 8D 43 08 48 8B 00 FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_api_hash_rotate_multiply_loop : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name iteration with rotate/multiply hash-loop fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate loop structure and export-table context; optimized parsers may contain similar byte sequences."
    strings:
        $signal_0 = { AC 3C 00 74 08 0F B6 C0 48 FF C1 }
        $signal_1 = { C1 C8 07 01 C8 69 C0 93 01 00 00 }
        $signal_2 = { 3B 44 24 08 75 E8 48 8B 4C 24 10 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_wow64_transition_gate : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a WOW64 transition marker with syscall dispatch and return-path fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Check the complete architecture transition and call site; compatibility layers and debuggers can contain transition stubs."
    strings:
        $signal_0 = { 64 FF 15 C0 00 00 00 83 C4 04 C3 }
        $signal_1 = { B8 33 00 00 00 64 FF 15 C0 00 00 00 }
        $signal_2 = { 8B E5 5D C2 10 00 90 90 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_unwind_metadata_walk : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE unwind-table traversal with indirect resolver call fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Interpret the offsets within a mapped PE image before attribution; runtimes and profilers parse unwind metadata."
    strings:
        $signal_0 = { 48 8B 05 10 20 30 40 48 8B 0C C8 }
        $signal_1 = { 8B 41 04 48 03 C1 48 85 C0 }
        $signal_2 = { FF D0 48 8B 5C 24 30 48 83 C4 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_exception_handler_dispatch_chain : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs exception-record access with context restoration and indirect dispatch fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review surrounding exception registration and code provenance; language runtimes use structured exception handlers."
    strings:
        $signal_0 = { 48 8B 42 10 48 8B 4A 18 48 85 C9 }
        $signal_1 = { 48 8B 49 30 48 8B 51 28 FF D2 }
        $signal_2 = { 48 83 C4 38 5F 5E 5B C3 90 90 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_thread_environment_block_api_lookup : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates TEB access with loader structures and indirect API invocation fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble the full context access and validate memory origin; profilers and thread libraries may inspect the TEB."
    strings:
        $signal_0 = { 65 48 8B 04 25 30 00 00 00 48 8B 40 60 }
        $signal_1 = { 48 8B 48 18 48 8B 49 10 48 85 C9 }
        $signal_2 = { FF 51 20 48 85 C0 74 04 33 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_indirect_branch_target_decode : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs indirect branch decoding with target validation and dispatch fragments."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review the branch target computation and memory provenance; JIT runtimes and dispatch tables use indirect branches."
    strings:
        $signal_0 = { 48 8B 44 24 18 48 33 44 24 20 48 85 C0 }
        $signal_1 = { 48 8B 4C 24 28 48 23 C8 74 05 FF E0 }
        $signal_2 = { 48 83 C4 30 5F C3 CC CC CC }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-nine correlated signatures; review the contextual guardrails.

rule vigor_x64_peb_ror17_export_resolver : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB traversal with export access and a rotate-17 name-hash loop."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble the full buffer and verify export-table flow; runtime loaders, profilers, and security research may include resolver fragments. Byte co-occurrence does not establish shellcode execution."
    strings:
        $signal_0 = { 65 48 8B 14 25 60 00 00 00 48 8B 52 18 }
        $signal_1 = { 8B 43 3C 48 01 D8 8B 80 88 00 00 00 }
        $signal_2 = { 0F B6 0E 48 FF C6 C1 CF 11 01 CF 85 C9 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_unicode_module_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 loader Unicode-name access with case folding and module hash iteration."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Verify architecture, loader offsets, and surrounding control flow; legitimate compatibility layers can inspect module names. Instruction fragments alone do not attribute a malicious family."
    strings:
        $signal_0 = { 65 48 8B 0C 25 60 00 00 00 48 8B 49 18 }
        $signal_1 = { 48 8B 71 60 0F B7 49 58 }
        $signal_2 = { 0F B7 06 48 83 C6 02 0C 20 C1 CB 0D 01 C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_ordinal_indirect_dispatch : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 export ordinal and function tables with indexed indirect dispatch."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect the export directory and actual instruction boundaries; manual PE loaders and debugging tools can use ordinal tables. The rule does not resolve pointers or validate instruction order."
    strings:
        $signal_0 = { 8B 50 24 48 01 DA 0F B7 0C 4A }
        $signal_1 = { 8B 50 1C 48 01 DA 8B 04 8A 48 01 D8 }
        $signal_2 = { 48 83 EC 28 FF D0 [0-8] 48 83 C4 28 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_crc32_qword_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB access, export-name indexing, and CRC32 hashing."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Confirm hash-loop data originates in exported names; optimized parsers and loader research may contain similar fragments. Static byte patterns do not prove API hashing at runtime."
    strings:
        $signal_0 = { 65 4C 8B 04 25 60 00 00 00 4D 8B 40 18 }
        $signal_1 = { 8B 70 20 48 01 DE 8B 34 8E 48 01 DE }
        $signal_2 = { F2 48 0F 38 F1 06 48 83 C6 08 48 85 F6 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_address_sort_dispatch : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 syscall-address comparisons with counter assignment and syscall dispatch."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Disassemble the table-building loop and syscall site; security products and syscall test suites may include these bytes. Co-occurrence does not show direct system calls are executed."
    strings:
        $signal_0 = { 48 3B 04 D1 76 ?? 48 87 04 D1 }
        $signal_1 = { 44 89 4C D1 08 41 FF C1 48 FF C2 }
        $signal_2 = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_neighbor_syscall_number_recovery : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 neighboring-stub scanning, service-number adjustment, and an indirect transition."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review mapped module provenance, stub stride, and transition target; low-level instrumentation may inspect neighboring stubs. This rule does not establish a hooked or bypassed API."
    strings:
        $signal_0 = { 48 83 C0 20 81 38 4C 8B D1 B8 }
        $signal_1 = { 0F B7 40 04 44 29 C8 4C 8B D1 }
        $signal_2 = { 49 83 C3 12 41 FF E3 CC CC }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_stack_aligned_resolver_call : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 stack-aligned resolver calls with GS-based loader discovery and hash argument loading."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Check call targets and ABI context; bootstrap runtimes and manually loaded libraries may align stacks and inspect the PEB. No complete executable instruction stream is inferred."
    strings:
        $signal_0 = { 48 89 E3 48 83 E4 F0 48 83 EC 20 }
        $signal_1 = { 65 48 8B 34 25 60 00 00 00 48 8B 76 18 }
        $signal_2 = { 49 89 C0 41 BA ?? ?? ?? ?? E8 [1-8] 48 89 DC }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_pe_executable_section_search : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE section-table traversal with executable-section flags and indirect address dispatch."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate PE offsets, section permissions, and branch targets; image loaders and diagnostics can traverse sections. The rule does not map images or establish executable memory."
    strings:
        $signal_0 = { 0F B7 48 06 0F B7 50 14 48 8D 74 10 18 }
        $signal_1 = { F7 46 24 00 00 00 20 74 ?? 8B 46 0C }
        $signal_2 = { 48 01 D8 48 83 C6 28 FF C9 75 ?? FF E0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_ntdll_prologue_scan : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 syscall prologue scanning with service-number reads and syscall instruction checks."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review the scanned module and complete call flow; endpoint monitoring and syscall research may inspect prologues. Raw fragments do not establish an evasion technique was executed."
    strings:
        $signal_0 = { 81 3E 4C 8B D1 B8 75 ?? 8B 46 04 }
        $signal_1 = { 66 81 7E 08 0F 05 75 ?? 48 89 F0 }
        $signal_2 = { 48 83 C6 20 48 FF C9 75 ?? 4C 8B D1 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_image_relocation_delta_apply : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 image-base delta calculation with DIR64 relocation decoding and patching."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect mapped image provenance and relocation bounds; legitimate manual loaders and packers apply relocations. Byte matches do not prove reflective code loading or malicious intent."
    strings:
        $signal_0 = { 48 8B 50 30 48 29 D3 48 85 DB }
        $signal_1 = { 0F B7 0E 89 C8 C1 E8 0C 83 F8 0A }
        $signal_2 = { 81 E1 FF 0F 00 00 48 01 D1 48 01 19 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_rol9_hash_compare : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 export-name walking with a rotate-9 hash and hash-selected indirect call."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate that the loop hashes export names and selects an API target; optimized lookup code and loader tests can share these fragments. The signature does not establish instruction order or execution."
    strings:
        $signal_0 = { 8B 78 20 48 01 DF 8B 3C 8F 48 01 DF }
        $signal_1 = { 0F B6 07 48 FF C7 C1 C2 09 31 C2 84 C0 }
        $signal_2 = { 44 39 D2 75 ?? 8B 40 1C 48 01 D8 FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-ten correlated signatures; review the contextual guardrails.

rule vigor_x64_export_ror11_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 loader discovery, export-name indexing, and rotate-11 additive hashing."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble the complete buffer and verify export-table data flow; manual loaders and security research may hash names. Fragment co-occurrence does not establish shellcode execution."
    strings:
        $signal_0 = { 65 4C 8B 1C 25 60 00 00 00 4D 8B 5B 18 }
        $signal_1 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_2 = { 0F B6 06 48 FF C6 C1 CA 0B 01 C2 [0-4] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_ror19_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 loader discovery, export-name indexing, and rotate-19 XOR hashing."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect hash inputs, instruction boundaries, and target selection; compatibility runtimes can use hashed imports. Static byte patterns do not prove a malicious payload or runtime invocation."
    strings:
        $signal_0 = { 65 4C 8B 1C 25 60 00 00 00 4D 8B 5B 18 }
        $signal_1 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_2 = { 0F B6 06 48 FF C6 C1 CA 13 31 C2 [0-4] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_fnv64_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing with the FNV64 prime and a 64-bit XOR/multiply loop."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Verify name-table provenance and hash-loop semantics; normal hash libraries and loader tooling can share instructions. The signature does not disassemble or demonstrate API resolution."
    strings:
        $signal_0 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_1 = { 49 B9 B3 01 00 00 00 01 00 00 }
        $signal_2 = { 0F B6 06 48 31 C2 49 0F AF D1 48 FF C6 [0-4] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_sdbm_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing with SDBM shift-add-subtract hashing and hash comparison."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Confirm that the loop hashes exported names and chooses a callable address; ordinary indexing code may use SDBM. Byte co-occurrence does not establish execution order or intent."
    strings:
        $signal_0 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_1 = { 89 D1 C1 E1 06 89 D7 C1 E7 10 01 F9 29 D1 }
        $signal_2 = { 0F B6 06 01 C1 89 CA 48 FF C6 44 39 C2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_jenkins_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing with Jenkins mixing and finalization fragments."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect loop inputs and surrounding call flow; generic hash implementations can contain the same mixing sequence. Resolver-like bytes alone do not establish shellcode or malicious attribution."
    strings:
        $signal_0 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_1 = { 01 C2 89 D1 C1 E1 0A 01 CA 89 D1 C1 E9 06 31 CA }
        $signal_2 = { 89 D1 C1 E1 03 01 CA 89 D1 C1 E9 0B 31 CA }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_forwarder_range_walk : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-range checks with forwarder separator scanning and module-name copying."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate export-directory bounds, forwarded names, and recursive target resolution; legitimate PE loaders process forwarders. Static fragments do not establish valid PE parsing or API invocation."
    strings:
        $signal_0 = { 44 39 D0 72 ?? 44 39 D8 73 ?? 48 01 D8 }
        $signal_1 = { 80 39 2E 74 ?? 48 FF C1 80 39 00 }
        $signal_2 = { 48 29 F1 48 89 CA F3 A4 C6 07 00 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_gate_ret_search : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall/return gate scanning with address capture and indirect x64 dispatch."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review the scanned module, complete transition path, and caller provenance; instrumentation and syscall research can find gates. Matching bytes do not prove an evasion method was executed."
    strings:
        $signal_0 = { 66 81 3E 0F 05 75 ?? 80 7E 02 C3 }
        $signal_1 = { 49 89 F3 48 83 C6 03 48 FF C9 }
        $signal_2 = { 4C 8B D1 44 89 D0 41 FF E3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_loader_backward_walk : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB loader access with backward list traversal and module-base selection."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Verify loader structure offsets, list integrity, and subsequent API use; diagnostics and custom runtimes may enumerate modules. Fragment matches do not establish a runnable resolver."
    strings:
        $signal_0 = { 65 4C 8B 24 25 60 00 00 00 4D 8B 64 24 18 }
        $signal_1 = { 4D 8B 6C 24 28 4D 8B 6D 08 }
        $signal_2 = { 49 8B 45 20 49 8B 75 50 0F B7 4E 00 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_import_thunk_fixup : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 import descriptor walking with ordinal tests and thunk-address writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect mapped image provenance, thunk bounds, and resolution targets; packers and legitimate manual loaders fix imports. Raw bytes do not prove reflective loading or malicious execution."
    strings:
        $signal_0 = { 8B 7E 0C 48 01 DF 8B 56 10 48 01 DA }
        $signal_1 = { 48 8B 0A 48 85 C9 74 ?? 48 0F BA E1 3F }
        $signal_2 = { 48 89 02 48 83 C2 08 48 83 C7 08 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_tls_callback_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE32+ TLS directory access with callback-table walking and attach-style calls."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Validate TLS directory bounds, mapped-image ownership, and call targets; runtime loaders may invoke TLS callbacks legitimately. Co-occurrence does not show any callback was executed."
    strings:
        $signal_0 = { 8B 88 D0 00 00 00 48 01 D9 48 8B 71 18 }
        $signal_1 = { 48 8B 06 48 85 C0 74 ?? 48 83 C6 08 }
        $signal_2 = { 45 31 C0 BA 01 00 00 00 48 89 D9 FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_hash_djb2_xor64 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing with 64-bit multiply-by-33 XOR hashing and hash comparison."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review hash-loop input and pointer selection in disassembly; generic lookup tables and manual loaders may share this code. Static byte patterns do not establish execution or family attribution."
    strings:
        $signal_0 = { 45 8B 53 20 4D 01 DA 43 8B 34 8A }
        $signal_1 = { 48 89 D1 48 C1 E1 05 48 01 CA 0F B6 06 48 31 C2 }
        $signal_2 = { 48 FF C6 84 C0 75 ?? 4C 39 C2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-eleven correlated signatures; review the contextual guardrails.

rule vigor_x64_export_ror23_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB access, export-name indexing, and ROR23 name hashing."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect disassembly, buffer origin, and call targets; authorized loaders and research may contain these fragments. Static co-occurrence does not establish instruction order, valid register flow, or executed shellcode."
    strings:
        $signal_0 = { 65 4C 8B 14 25 60 00 00 00 4D 8B 52 18 }
        $signal_1 = { 45 8B 4A 20 4D 01 D1 43 8B 34 81 }
        $signal_2 = { 0F B6 06 48 FF C6 C1 CA 17 01 C2 [0-6] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_rol13_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB access, export-name indexing, and ROL13 name hashing."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review the actual instruction stream, buffer provenance, and resolver targets; legitimate protection tools may share these fragments. Byte co-occurrence does not reconstruct a complete API resolver or prove execution."
    strings:
        $signal_0 = { 65 4C 8B 14 25 60 00 00 00 4D 8B 52 18 }
        $signal_1 = { 45 8B 4A 20 4D 01 D1 43 8B 34 81 }
        $signal_2 = { 0F B6 06 48 FF C6 C1 C2 0D 31 C2 [1-6] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_fnv32_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing, a 32-bit FNV offset basis, and an FNV-prime multiply loop."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect surrounding x64 code and input provenance; hashing libraries and authorized loaders may contain similar instructions. These fragments do not establish a connected resolver, executable buffer, or malicious intent."
    strings:
        $signal_0 = { 45 8B 4A 20 4D 01 D1 43 8B 34 81 }
        $signal_1 = { BA C5 9D 1C 81 48 85 F6 }
        $signal_2 = { 0F B6 06 31 C2 69 D2 93 01 00 01 48 FF C6 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_module_length_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 loader access, counted Unicode names, and case-folded module hashing."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Check loader-list offsets, architecture, and the full hashing loop; ordinary diagnostics and packers can walk module metadata. Static bytes do not establish valid runtime pointers or execution of a resolver."
    strings:
        $signal_0 = { 65 48 8B 3C 25 60 00 00 00 48 8B 7F 18 }
        $signal_1 = { 0F B7 4F 58 48 8B 77 60 }
        $signal_2 = { 0F B7 06 66 83 C8 20 C1 CA 09 01 C2 48 83 C6 02 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_binary_name_search : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name table indexing, search midpoint calculation, and bytewise name comparison."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect surrounding export parsing and branch targets; legitimate dynamic loaders may implement binary name search. Co-occurring fragments do not establish a complete search algorithm or any resolved API call."
    strings:
        $signal_0 = { 8B 78 20 48 01 DF 44 8B 40 18 }
        $signal_1 = { 43 8D 0C 08 D1 E9 8B 34 8F 48 01 DE }
        $signal_2 = { 0F B6 06 3A 02 75 ?? 48 FF C6 48 FF C2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_stub_disk_copy : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall-prologue recognition, a bounded stub copy, and indirect dispatch setup."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review source-image mapping, stub boundaries, and dispatch targets; compatibility and endpoint tools can copy stubs. Byte presence does not prove clean-image provenance, unhooking, or an executed system call."
    strings:
        $signal_0 = { 81 3F 4C 8B D1 B8 75 ?? 48 89 FE }
        $signal_1 = { B9 20 00 00 00 F3 A4 48 89 D8 }
        $signal_2 = { 4C 8B D1 48 83 EC 28 FF D3 48 83 C4 28 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_exception_table_register : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE exception-directory access, runtime-function counting, and registration-call arguments."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect image layout, exception-table bounds, and the registration target; approved in-memory loaders may use these sequences. Static fragments do not validate a PE image or demonstrate reflective execution."
    strings:
        $signal_0 = { 8B 88 A0 00 00 00 48 01 D9 }
        $signal_1 = { 8B 80 A4 00 00 00 31 D2 41 B9 0C 00 00 00 41 F7 F1 }
        $signal_2 = { 49 89 D8 89 C2 48 83 EC 28 FF D7 48 83 C4 28 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_delay_import_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates delay-import directory access, descriptor fields, and import-slot updates."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review delay-load descriptors, imported modules, and memory protections; legitimate loaders can use these fragments. Their presence does not establish valid import binding, instruction order, or executed code."
    strings:
        $signal_0 = { 8B B0 F0 00 00 00 48 01 DE }
        $signal_1 = { 8B 4E 04 48 01 D9 8B 7E 0C 48 01 DF }
        $signal_2 = { 48 89 07 48 83 C7 08 48 83 C6 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_api_set_namespace_walk : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 API-set map access with namespace-entry and value-array indexing."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate API-set schema version, pointers, and caller provenance; Windows compatibility loaders can inspect this map. A byte match does not reconstruct namespace values or establish an executed API resolution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 48 8B 40 68 }
        $signal_1 = { 8B 48 10 8B 50 0C 48 01 C1 }
        $signal_2 = { 44 8B 49 10 4D 01 C1 44 8B 51 14 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_security_cookie_init : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates load-config access, a security-cookie pointer, and entropy mixing with a cookie write."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect load-config version, cookie destination, and initialization flow; legitimate runtime loaders also initialize cookies. Static co-occurrence cannot establish a valid mapped image or reflective execution."
    strings:
        $signal_0 = { 8B 88 D8 00 00 00 48 01 D9 }
        $signal_1 = { 48 8B 79 58 48 85 FF 74 ?? }
        $signal_2 = { 0F 31 48 C1 E2 20 48 09 D0 48 31 E0 48 89 07 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_pe_section_copy_loop : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE section-table discovery, raw section copy arguments, and section-stride iteration."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Verify section bounds, mapped destination, and surrounding code; unpackers and legitimate manual loaders can copy sections. These fragments do not prove a valid executable image, control transfer, or malicious intent."
    strings:
        $signal_0 = { 0F B7 50 14 48 8D 74 10 18 44 0F B7 48 06 }
        $signal_1 = { 8B 7E 0C 48 01 DF 8B 56 14 4C 01 C2 }
        $signal_2 = { 56 8B 4E 10 48 89 D6 F3 A4 5E 48 83 C6 28 41 FF C9 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-thirteen correlated signatures; review the contextual guardrails.

rule vigor_x64_peb_ldr_hash_walk_variant_a : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB access, loader-list traversal, and a distinct export-name hash loop."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate instruction boundaries, loader structure offsets, and hash data flow; diagnostics and compatibility runtimes can enumerate modules. Static fragments do not establish API resolution or execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 48 8B 40 18 }
        $signal_1 = { 48 8B 58 20 48 85 DB 74 08 48 8B 1B }
        $signal_2 = { 0F B6 06 C1 CA 07 01 C2 48 FF C6 [0-4] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_ldr_hash_walk_variant_b : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a second loader-list traversal shape with export indexing and rotate-based hashing."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble the surrounding buffer and verify module selection and hash inputs; ordinary loaders may contain similar operations. Fragment co-occurrence does not prove a runnable resolver."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 48 8B 40 18 }
        $signal_1 = { 48 8B 70 20 48 85 F6 74 09 48 8B 36 }
        $signal_2 = { 0F B6 01 48 FF C1 C1 CA 0D 31 C2 [0-4] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_stub_module_scan : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall instruction scanning with a neighboring return gate and indirect transfer."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review the inspected module, scan bounds, and full transition path; instrumentation and system research may inspect syscall stubs. The bytes do not demonstrate evasion or execution."
    strings:
        $signal_0 = { 0F B7 06 66 3D 0F 05 74 ?? 48 FF C6 }
        $signal_1 = { 66 81 3E 0F 05 75 ?? 80 7E 02 C3 }
        $signal_2 = { 4C 8B D1 8B C2 49 89 C0 41 FF E0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_directory_forwarder_scan : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export directory bounds with forwarder string scanning and pointer range checks."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Validate PE bounds, string termination, and target resolution in disassembly; legitimate module loaders parse forwarded exports. Static bytes do not prove valid parsing or API invocation."
    strings:
        $signal_0 = { 8B 41 3C 48 01 C8 8B 90 88 00 00 00 }
        $signal_1 = { 80 3A 2E 74 05 48 FF C2 80 3A 00 }
        $signal_2 = { 48 39 C1 72 08 48 39 D1 73 03 48 01 C2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_relocation_delta_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates relocation block iteration with image-base delta application and pointer updates."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect the mapped image, relocation types, and memory ownership; packers and legitimate loaders relocate images. Co-occurring instruction fragments do not establish a malicious mapping."
    strings:
        $signal_0 = { 8B 4A 04 48 01 D1 85 C9 74 0B }
        $signal_1 = { 48 8B 06 48 01 F0 48 89 06 48 83 C6 08 }
        $signal_2 = { 48 29 D8 48 01 C1 48 83 C2 08 48 39 CA }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_import_name_lookup : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates import descriptor traversal with name comparison and resolved-address storage."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Verify descriptor bounds, module provenance, and target function selection; compatibility loaders resolve imports legitimately. Static fragments do not establish reflective loading or execution."
    strings:
        $signal_0 = { 8B 46 0C 48 01 F0 8B 4E 10 48 01 F1 }
        $signal_1 = { 48 8B 0A 48 85 C9 74 07 48 FF C2 80 3A 00 }
        $signal_2 = { 48 89 07 48 83 C7 08 48 83 C6 14 48 39 F2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_tls_callback_array_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PE TLS directory lookup with callback-array iteration and indirect callback dispatch."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Validate TLS directory bounds, mapped image ownership, and call target; normal runtime loaders invoke TLS callbacks. Co-occurrence does not show that a callback was reached."
    strings:
        $signal_0 = { 8B 88 D0 00 00 00 48 01 D9 48 8B 49 18 }
        $signal_1 = { 48 8B 01 48 85 C0 74 08 48 83 C1 08 48 39 D9 }
        $signal_2 = { 45 31 C0 BA 01 00 00 00 48 89 D9 FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_transition_register_setup : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall-number selection with register setup and syscall transition fragments."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review the calling convention, system-call number provenance, and surrounding control flow; instrumentation may implement low-level system interfaces. Byte matches do not prove a bypass or execution."
    strings:
        $signal_0 = { 0F 05 48 83 C4 28 C3 }
        $signal_1 = { B8 ?? ?? 00 00 4C 8B D1 0F 05 }
        $signal_2 = { 49 89 CA 4C 89 D1 41 B8 00 00 00 00 0F 05 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_api_hash_fnv1a_export_loop : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name iteration with the 64-bit FNV prime and xor-multiply accumulation."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Confirm loop input, hash constants, and export lookup result in disassembly; normal hash libraries can share fragments. The signature does not prove API resolution or malicious intent."
    strings:
        $signal_0 = { 45 8B 4A 20 4D 01 D1 43 8B 04 89 }
        $signal_1 = { 49 B9 B3 01 00 00 00 01 00 00 }
        $signal_2 = { 0F B6 16 48 31 D0 49 0F AF C1 48 FF C6 [0-4] 84 D2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_module_list_unicode_name_compare : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates loader module-list access with Unicode name comparison and base-address retrieval."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Check loader structure layout, string bounds, and module selection; runtime diagnostics may inspect loaded modules. Co-occurring fragments do not establish an API resolver or execution."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 48 8B 40 18 }
        $signal_1 = { 48 8B 48 60 0F B7 11 0F B7 1E 66 39 DA 75 ?? 48 83 C1 02 }
        $signal_2 = { 48 8B 41 30 48 85 C0 74 06 48 8B 40 10 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_ordinal_thunk_table_lookup : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates ordinal flag testing with export ordinal-table indexing and function-address selection."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review ordinal bounds, export directory provenance, and mapped-image state; packers and loaders may resolve ordinal imports. Static bytes do not prove a valid import fixup or execution."
    strings:
        $signal_0 = { 48 0F BA E1 3F 73 09 48 81 E1 FF FF 00 00 }
        $signal_1 = { 0F B7 04 4A 8B 04 81 48 01 D8 }
        $signal_2 = { 8B 4E 1C 48 01 F1 8B 04 81 48 01 F8 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-fifteen correlated signatures; review the contextual guardrails.

rule vigor_x64_teb_peb_sdbm_resolver : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a TEB-to-PEB access, loader-list traversal, and an SDBM-style byte hash."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the TEB access and module-name hash loop and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 65 48 8B 04 25 30 00 00 00 48 8B 40 60 }
        $signal_1 = { 48 8B 40 18 48 8B 70 10 48 8B 76 30 }
        $signal_2 = { 0F B6 0F 69 D2 3F 00 01 00 01 CA 48 FF C7 [0-4] 84 C9 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_casefold_rol7_resolver : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing, case folding with rotate hashing, and ordinal-table selection."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the export table and case-folded rotate hash and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 44 8B 4B 20 49 01 D9 43 8B 34 81 }
        $signal_1 = { 0F B6 06 0C 20 C1 C2 07 01 C2 48 FF C6 }
        $signal_2 = { 44 39 D2 75 ?? 44 8B 4B 24 49 01 D9 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_murmur3_mix_resolver : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing with Murmur3 block and accumulator mixing constants."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the export-name iteration and Murmur3-style mixing and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 44 8B 43 20 49 01 D8 41 8B 34 88 }
        $signal_1 = { 69 C0 51 2D 9E CC C1 C0 0F 69 C0 93 35 87 1B }
        $signal_2 = { 31 C2 C1 C2 0D 6B D2 05 81 C2 64 6B 54 E6 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_shared_userdata_gate : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates shared-user-data gating, a syscall stub, and fallback-transition scanning."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the shared-user-data branch and adjacent transition scan and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { F6 04 25 08 03 FE 7F 01 75 ?? }
        $signal_1 = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
        $signal_2 = { 66 81 7E 12 CD 2E 75 ?? 48 83 C6 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_downward_neighbor_recovery : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates downward syscall-stub scanning, neighbor number recovery, and indirect dispatch."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the downward neighbor scan and service-number adjustment and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 48 83 E8 20 81 38 4C 8B D1 B8 }
        $signal_1 = { 0F B7 40 04 44 01 C8 41 FF C1 }
        $signal_2 = { 4C 8B D1 41 89 C2 49 83 C3 12 41 FF E3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_section_protection_flags : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates section protection-bit extraction, image-relative section addressing, and protection dispatch."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the section-characteristic translation and protection callback and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 8B 46 24 C1 E8 1D 83 E0 07 }
        $signal_1 = { 48 8B 4F 30 8B 56 0C 48 01 CA 44 8B 46 08 }
        $signal_2 = { 4C 8D 4C 24 30 FF D5 [0-4] 48 83 C6 28 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_tls_index_copy : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates TLS-directory index access, index copying, and callback-array dispatch."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the TLS index destination and callback iteration and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 8B 80 D0 00 00 00 48 01 D8 48 8B 48 10 }
        $signal_1 = { 8B 11 89 17 48 8B 70 18 }
        $signal_2 = { 48 8B 06 48 85 C0 74 ?? 48 83 C6 08 FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_unwind_entry_registration : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates exception-directory access, unwind entry sizing, and registration-style dispatch."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the unwind directory, entry-count calculation, and registration target and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 8B 90 A0 00 00 00 48 01 DA }
        $signal_1 = { 44 8B 80 A4 00 00 00 41 B9 0C 00 00 00 }
        $signal_2 = { 44 89 C0 31 D2 41 F7 F1 49 89 D8 FF D7 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_forwarder_ordinal_parse : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates hash-prefixed forwarder parsing, decimal ordinal accumulation, and export lookup."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the forwarded-export ordinal parser and table bounds and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 80 3E 23 75 ?? 48 FF C6 }
        $signal_1 = { 0F B6 06 83 E8 30 6B C9 0A 01 C1 48 FF C6 }
        $signal_2 = { 2B 4F 10 8B 57 1C 48 01 DA 8B 04 8A 48 01 D8 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_api_set_v6_value_entry_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB API-set-map access, a version-six guard, and value-entry addressing."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the API-set version check and namespace/value entry bounds and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 65 48 8B 1C 25 60 00 00 00 48 8B 5B 68 }
        $signal_1 = { 83 3B 06 75 ?? 8B 4B 10 48 01 D9 }
        $signal_2 = { 8B 71 14 48 01 DE 8B 7E 0C 48 01 DF }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_delay_unload_iat_copy : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates delay-import-directory access, unload-IAT addressing, and thunk copying."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the delay descriptor and original versus unload import tables and verify instruction boundaries, architecture, provenance, and surrounding control flow; legitimate loaders and security tooling can contain these fragments. Co-occurring bytes do not prove a runnable loader or malicious intent."
    strings:
        $signal_0 = { 8B 86 F0 00 00 00 48 01 F0 }
        $signal_1 = { 8B 78 18 48 01 F7 8B 48 0C 48 01 F1 }
        $signal_2 = { 48 8B 11 48 89 17 48 83 C1 08 48 83 C7 08 [0-4] 48 85 D2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-seventeen correlated signatures; review the contextual guardrails.

rule vigor_x64_export_dword_name_compare : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name indexing, dword API-name comparisons, and export ordinal lookup."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble the export-name comparisons and ordinal lookup and verify instruction boundaries and table bounds; legitimate resolvers and security tools can share these bytes. Static fragments do not prove a runnable resolver, linked instruction flow, or malicious intent."
    strings:
        $signal_0 = { 8B 53 20 48 01 DA 8B 34 8A 48 01 DE }
        $signal_1 = { 81 3E 47 65 74 50 75 ?? 81 7E 04 72 6F 63 41 }
        $signal_2 = { 8B 53 24 48 01 DA 0F B7 0C 4A 8B 53 1C 48 01 DA }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_reverse_byte_hash : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates export-name addressing, reverse byte hashing, and hash-checked ordinal selection."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review reverse iteration bounds, rotate/XOR hashing, and ordinal selection in disassembly; legitimate compact loaders may contain these fragments. Co-occurring bytes do not establish architecture-correct execution, related instructions, or malicious intent."
    strings:
        $signal_0 = { 44 8B 43 20 49 01 D8 43 8B 34 90 48 01 DE }
        $signal_1 = { 0F B6 0E C1 C8 05 31 C8 48 FF CE [1-5] 48 39 FE }
        $signal_2 = { 44 39 D8 75 ?? 44 8B 4B 24 49 01 D9 43 0F B7 04 51 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_bound_import_clear : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates bound-import directory access, directory clearing, and import-thunk replacement."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble directory addressing, bound-import invalidation, and thunk replacement against the actual PE layout; legitimate image loaders can perform these operations. Byte co-occurrence does not prove valid imports, executable control flow, or malicious loading."
    strings:
        $signal_0 = { 48 8D 8F E0 00 00 00 8B 01 85 C0 }
        $signal_1 = { 48 C7 87 E0 00 00 00 00 00 00 00 }
        $signal_2 = { 48 89 06 48 83 C6 08 48 83 C7 08 [0-4] 48 8B 07 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_dir64_relocation_filter : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates relocation-block sizing, DIR64 type filtering, and image-delta application."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Verify relocation block bounds, the DIR64 type test, and target address calculation in disassembly; legitimate PE loaders and instrumentation can share these bytes. Static fragments do not establish a mapped image, correct relocation, or malicious intent."
    strings:
        $signal_0 = { 44 8B 4E 04 41 83 E9 08 41 D1 E9 }
        $signal_1 = { 0F B7 16 89 D1 C1 E9 0C 83 F9 0A }
        $signal_2 = { 81 E2 FF 0F 00 00 4C 01 C2 4C 01 12 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_loadconfig_guard_table : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates load-configuration directory access, guard-table fields, and indirect registration."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect PE load-configuration version, guard-table bounds, and the indirect call target; legitimate CFG-aware loaders can contain these fragments. Byte co-occurrence does not prove a valid guard table, a registration call, or malicious behavior."
    strings:
        $signal_0 = { 8B 87 D8 00 00 00 48 01 D8 }
        $signal_1 = { 48 8B 88 80 00 00 00 48 8B 90 88 00 00 00 }
        $signal_2 = { 4C 8D 44 24 40 41 B9 01 00 00 00 [0-4] FF D6 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_runtime_function_search : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates exception-directory addressing, twelve-byte function-entry indexing, and range checks."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review exception-directory bounds, RUNTIME_FUNCTION indexing, and relative address comparisons in disassembly; legitimate unwind support can match. Static co-occurrence does not establish valid unwind metadata, executable control flow, or malicious loading."
    strings:
        $signal_0 = { 44 8B 8F A0 00 00 00 49 01 D9 }
        $signal_1 = { 48 8D 04 52 49 8D 04 81 44 8B 00 }
        $signal_2 = { 44 39 C1 72 ?? 3B 48 04 73 ?? 8B 40 08 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_main_image_export_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB main-image discovery, export-directory access, and ordinal-to-address resolution."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble PEB image-base access and export resolution, checking module ownership and table bounds; legitimate bootstrap and inspection code can contain these bytes. Co-occurrence does not prove a linked resolver, a valid call target, or malicious execution."
    strings:
        $signal_0 = { 65 48 8B 0C 25 60 00 00 00 48 8B 59 10 }
        $signal_1 = { 8B 43 3C 48 01 D8 8B 80 88 00 00 00 48 01 D8 }
        $signal_2 = { 0F B7 0C 56 41 8B 04 8F 48 01 D8 [0-4] FF D0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_rel32_hook_target_probe : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates relative-jump hook recognition, target calculation, and syscall-prologue inspection."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Verify hook provenance, rel32 sign extension, target mapping, and syscall-stub boundaries in disassembly; endpoint agents and diagnostic tools may perform the same inspection. Byte matches do not establish hook bypass or a runnable syscall dispatcher."
    strings:
        $signal_0 = { 80 3F E9 75 ?? 48 63 47 01 }
        $signal_1 = { 48 8D 44 07 05 48 89 C7 }
        $signal_2 = { 81 3F 4C 8B D1 B8 75 ?? 0F B7 47 04 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_int2e_transition_fallback : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall register setup, shared-user-data testing, and an INT 2E fallback transition."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect register setup, shared-user-data gating, and transition boundaries in disassembly; operating-system libraries and compatibility tooling can contain these bytes. Co-occurrence does not establish related fragments, a runnable stub, or malicious intent."
    strings:
        $signal_0 = { 4C 8B D1 B8 ?? ?? 00 00 }
        $signal_1 = { F6 04 25 08 03 FE 7F 01 }
        $signal_2 = { 75 03 0F 05 C3 CD 2E C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_api_set_v4_alias_entry_walk : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates API-set map access, a version-four guard, and alias value-array addressing."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Check API-set namespace version, entry strides, and alias value bounds in disassembly; legitimate compatibility loaders can use the same structures. Static bytes do not establish a valid namespace, linked instruction flow, or malicious loading."
    strings:
        $signal_0 = { 65 48 8B 34 25 60 00 00 00 48 8B 76 68 }
        $signal_1 = { 83 3E 04 75 ?? 48 8D 7E 10 }
        $signal_2 = { 8B 47 14 48 01 F0 8B 48 04 48 83 C0 08 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_delay_import_rva_attribute : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates delay-import directory access, RVA attribute testing, and import-table addressing."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Disassemble delay-import descriptor addressing, RVA attributes, and thunk-table bounds; legitimate manual mappers and analysis tools can share these fragments. Co-occurrence does not establish a correct import graph, executable loader, or malicious intent."
    strings:
        $signal_0 = { 44 8B 87 F0 00 00 00 49 01 D8 }
        $signal_1 = { 41 F6 00 01 74 ?? 41 8B 40 04 48 01 D8 }
        $signal_2 = { 41 8B 70 0C 48 01 DE 41 8B 78 10 48 01 DF }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-nineteen correlated signatures; review the contextual guardrails.

rule vigor_x64_api_set_v2_namespace_values : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PEB API-set access, version-two namespace layout, and value-name resolution fragments."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review disassembly, namespace version, resolved host libraries, and buffer provenance; compatibility loaders or security research may contain these fragments. Co-occurring bytes do not establish instruction boundaries, execution order, a connected resolver, or malicious intent."
    strings:
        $signal_0 = { 65 48 8B 14 25 60 00 00 00 48 8B 52 68 }
        $signal_1 = { 83 3A 02 75 ?? 8B 4A 04 48 8D 72 08 }
        $signal_2 = { 8B 46 08 48 01 D0 8B 78 08 48 01 D7 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_adler32_name_hash : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 export-name iteration with Adler-style accumulation and modulus reduction."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect the export directory, accumulator widths, modulus, hash comparisons, and call targets; legitimate checksum code and import-free loaders may share these fragments. Static byte co-occurrence does not establish an API resolver, executable data flow, or family attribution."
    strings:
        $signal_0 = { 44 8B 4F 20 49 01 D9 43 8B 34 91 48 01 DE }
        $signal_1 = { 0F B6 06 01 C1 01 CA 48 FF C6 [0-4] 84 C0 }
        $signal_2 = { B8 F1 FF 00 00 39 C1 72 ?? 29 C1 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_fnv1_multiply_xor : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 export-name selection with an FNV seed and multiply-before-XOR name hashing."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Verify instruction boundaries, hash seed, multiplication order, export-name input, and final dispatch; legitimate hashing or compatibility loaders can contain this combination. Byte fragments alone do not establish execution, API resolution, or malicious intent."
    strings:
        $signal_0 = { 44 8B 4F 20 49 01 D9 43 8B 34 91 48 01 DE }
        $signal_1 = { B9 C5 9D 1C 81 48 85 F6 }
        $signal_2 = { 69 C9 93 01 00 01 0F B6 06 31 C1 48 FF C6 [1-5] 84 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_name_length_casefold : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 export-name selection, bytewise length scanning, and case-folded name comparison."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Inspect export-table bounds, requested name lengths, comparison targets, and resolved function use; ordinary custom loaders can compare export names. Static co-occurrence does not prove connected loops, valid disassembly, a reachable call, or malicious intent."
    strings:
        $signal_0 = { 8B 57 20 48 01 DA 8B 34 8A 48 01 DE }
        $signal_1 = { 31 C9 80 3C 0E 00 74 ?? 48 FF C1 }
        $signal_2 = { 0F B6 04 0E 0C 20 41 3A 04 08 75 ?? 48 FF C1 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_short_jump_stub_probe : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 short-jump hook inspection with target-prologue checks and transition-offset recovery."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Review the inspected module, jump displacement, verified prologue, and subsequent call target; hook diagnostics and authorized endpoint tests may share these bytes. Matching fragments do not establish a valid syscall number, hook bypass, execution order, or a working dispatcher."
    strings:
        $signal_0 = { 80 3F EB 75 ?? 48 0F BE 47 01 }
        $signal_1 = { 48 8D 7C 07 02 81 3F 4C 8B D1 B8 }
        $signal_2 = { 0F B7 47 04 49 89 FB 49 83 C3 12 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_section_tail_zero_fill : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 PE section sizing, virtual-tail calculation, and bounded zero-fill loop fragments."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect PE section bounds, allocation sizes, destination permissions, and loader provenance; legitimate manual mappers or forensic tools can zero virtual section tails. Byte co-occurrence does not establish an allocated image, connected copy loop, reflective execution, or malicious intent."
    strings:
        $signal_0 = { 8B 4E 08 8B 56 10 39 D1 76 ?? }
        $signal_1 = { 29 D1 8B 7E 0C 48 01 DF 48 01 D7 }
        $signal_2 = { 31 C0 F3 AA 48 83 C6 28 41 FF C8 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_mapped_header_zeroing : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 image-header sizing, mapped-base zeroing, and memory-protection call setup."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Review image provenance, SizeOfHeaders validation, protection changes, and the actual destination; approved packers or research loaders may remove mapped headers. Matching bytes do not prove header erasure, connected calls, execution, or malicious intent."
    strings:
        $signal_0 = { 8B 48 54 48 89 DF 48 85 C9 }
        $signal_1 = { 31 C0 F3 AA 48 89 D9 48 89 F2 }
        $signal_2 = { 41 B8 04 00 00 00 4C 8D 4C 24 38 [0-4] FF D5 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_tls_rawdata_copy : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 TLS-directory discovery with raw-data extent calculation and template copying."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Inspect TLS directory bounds, raw-data addresses, allocated storage, and index writes; legitimate runtime loaders and emulators implement TLS setup. Static fragments do not establish valid pointer relationships, a complete mapped image, or reflective execution."
    strings:
        $signal_0 = { 8B 90 D0 00 00 00 48 01 DA 48 8B 32 }
        $signal_1 = { 48 8B 4A 08 48 29 F1 8B 42 20 }
        $signal_2 = { 48 89 EF F3 A4 48 8B 42 10 89 18 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_import_timestamp_clear : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 import-directory discovery, descriptor timestamp clearing, and descriptor iteration."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review import descriptor bounds, timestamp writes, library resolution, and loader provenance; authorized PE repair or manual mapping tools may share these fragments. Byte co-occurrence does not establish valid descriptors, connected control flow, or code execution."
    strings:
        $signal_0 = { 8B B0 90 00 00 00 48 01 DE }
        $signal_1 = { C7 46 04 00 00 00 00 8B 7E 0C }
        $signal_2 = { 48 01 DF 48 83 C6 14 83 3E 00 75 ?? }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_rip_indirect_hook_probe : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 RIP-indirect hook inspection, pointer following, and syscall-prologue validation."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "Inspect RIP-relative displacement bounds, pointer readability, module origin, and final dispatch; legitimate hook inspection or compatibility tools can contain these bytes. Static fragments do not establish safe dereferences, a recovered syscall, a bypass, or execution."
    strings:
        $signal_0 = { 66 81 3F FF 25 75 ?? 48 63 47 02 }
        $signal_1 = { 48 8B 7C 07 06 48 85 FF 74 ?? }
        $signal_2 = { 81 3F 4C 8B D1 B8 75 ?? 44 0F B7 47 04 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_reflective_exception_directory_bounds : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 exception-directory lookup, runtime-function extent checks, and unwind-data resolution."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "Review image bounds, runtime-function record counts, unwind versions, and registration paths; legitimate unwind parsers and custom loaders can contain these fragments. Co-occurrence does not establish valid exception records, instruction order, reflective execution, or malicious intent."
    strings:
        $signal_0 = { 8B B7 A0 00 00 00 48 01 DE 8B 8F A4 00 00 00 }
        $signal_1 = { 8B 06 3B 46 04 73 ?? 48 83 C6 0C }
        $signal_2 = { 8B 56 08 83 E2 FC 48 01 DA 0F B6 02 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-one correlated signatures; review the contextual guardrails.

rule vigor_x64_peb_ldr_list_walk_fragment : shellcode_x64 windows x64 attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates three x64 fragments associated with process environment and loader-list traversal."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1055"
        false_positive_guardrail = "Treat these byte fragments as triage indicators only; runtime introspection, compatibility layers, and instrumentation may use related instructions. Validate control flow, PE context, and the containing module."
    strings:
        $signal_0 = { 48 8B 41 18 48 8B 40 20 }
        $signal_1 = { 48 85 C0 74 05 48 8B 00 }
        $signal_2 = { 48 8B 48 10 48 85 C9 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_name_hash_compare : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates x64 rotate, compare, and export-table traversal fragments used in name-hash resolution."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Hash loops and export walking also appear in loaders and compatibility code; inspect the complete function, constants, module context, and call sites before drawing conclusions."
    strings:
        $signal_0 = { C1 C8 0D 03 C1 3D ?? ?? ?? ?? }
        $signal_1 = { 48 8B 4B 20 48 85 C9 }
        $signal_2 = { 75 06 33 C0 48 83 C4 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_stub_table_lookup : shellcode_x64 windows x64 attack_t1106 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates syscall-stub inspection with a bounded service-table lookup and return sequence."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1106"
        false_positive_guardrail = "System libraries and security tools inspect native stubs; compare bytes with the platform build and signed module. A short sequence does not establish an invoked syscall or malicious behavior."
    strings:
        $signal_0 = { 4C 8B D1 B8 ?? ?? ?? ?? }
        $signal_1 = { 0F 05 C3 90 90 }
        $signal_2 = { 48 8B 05 [1-3] ?? ?? ?? ?? 48 85 C0 74 05 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_rip_relative_indirect_call_chain : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates RIP-relative pointer loading with an indirect call and register restoration fragment."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "RIP-relative calls are common compiler output; validate resolved targets, surrounding basic blocks, and image provenance. Static fragments do not prove reflective loading."
    strings:
        $signal_0 = { 48 8B 05 [1-4] ?? ?? ?? ?? FF D0 48 85 C0 48 8B C8 }
        $signal_1 = { FF 15 [1-4] ?? ?? ?? ?? 48 85 C0 48 8B D8 }
        $signal_2 = { 48 83 C4 28 5B 5E C3 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_peb_api_set_namespace_resolve : shellcode_x64 windows x64 attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PEB access with API-set namespace pointer traversal and module-name comparison."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1055"
        false_positive_guardrail = "Runtime libraries and diagnostics may read process structures; confirm offsets for the target build and surrounding data flow. Do not treat an offset match as proof of API resolution or injection."
    strings:
        $signal_0 = { 65 48 8B 04 25 60 00 00 00 }
        $signal_1 = { 48 8B 40 68 48 85 C0 }
        $signal_2 = { 48 8B 4C 24 30 48 3B C8 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_unwind_directory_bounds_probe : shellcode_x64 windows x64 attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates exception-directory bounds checks with image-base arithmetic and a guarded indirect read."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027"
        false_positive_guardrail = "Unwind parsing is normal in debuggers and runtimes; verify the image format, range checks, and caller context. These fragments alone do not show malformed input handling or evasion."
    strings:
        $signal_0 = { 48 8B 41 70 48 85 C0 }
        $signal_1 = { 48 03 C1 48 3B D0 73 04 }
        $signal_2 = { 0F B7 4A 02 48 3B C1 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_tls_callback_array_copy : shellcode_x64 windows x64 attack_t1620 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates TLS directory access with callback iteration and a destination copy fragment."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1620"
        false_positive_guardrail = "TLS processing is a loader responsibility and may appear in instrumentation; inspect the actual directory and call graph. A byte match does not establish callback execution or code injection."
    strings:
        $signal_0 = { 48 8B 49 58 48 85 C9 }
        $signal_1 = { 48 8B 04 C1 48 85 C0 }
        $signal_2 = { F3 A4 48 83 C4 20 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_section_header_zeroing_loop : shellcode_x64 windows x64 attack_t1070_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates section-header iteration with zero-fill stores and a bounded pointer update."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1070.004"
        false_positive_guardrail = "Image editors, packers, and test tools can rewrite section metadata; inspect the file mapping and write target. Confirm the loop's runtime effect before interpreting it as evidence removal."
    strings:
        $signal_0 = { 48 8B 4B 18 48 85 C9 }
        $signal_1 = { C6 04 01 00 48 FF C1 }
        $signal_2 = { 48 83 F9 28 72 05 48 8B 03 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_import_directory_timestamp_scrub : shellcode_x64 windows x64 attack_t1070_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates import-directory traversal with timestamp clearing and a guarded descriptor loop."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1070.004"
        false_positive_guardrail = "Reproducible-build and image-rewriting tools may normalize timestamps; compare original and processed images and validate the target field. Static fragments do not establish intent."
    strings:
        $signal_0 = { 48 8B 41 78 48 85 C0 }
        $signal_1 = { 89 50 04 48 83 C2 14 }
        $signal_2 = { 48 85 C9 75 F5 33 C0 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_api_set_v2_contract_redirect : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates API-set contract hashing with namespace entry traversal and host redirection fragments."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Compatibility shims and runtime loaders resolve API-set contracts; verify the namespace version and selected host module. Byte fragments do not prove a concealed import or malicious redirect."
    strings:
        $signal_0 = { 48 8B 43 08 48 8B 40 10 }
        $signal_1 = { 48 8B 51 18 48 85 D2 }
        $signal_2 = { 0F B6 04 0A 33 C1 C1 C8 07 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_module_list_unlink_write_sequence : shellcode_x64 windows x64 attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates loader-list pointer updates with neighboring link writes and a register guard."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1055"
        false_positive_guardrail = "Loader and diagnostic code can traverse linked lists; inspect write targets, module ownership, and call context. These fragments do not prove module concealment or an executed unlink."
    strings:
        $signal_0 = { 48 8B 41 10 48 8B 50 08 }
        $signal_1 = { 48 89 51 08 48 89 4A 10 }
        $signal_2 = { 48 85 C9 74 08 48 8B 01 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-three correlated signatures; review the contextual guardrails.

rule vigor_x64_peb_r12_loader_memory_order : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for GS-based PEB access with r12/r13 loader-pointer traversal."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for GS-based PEB access with r12/r13 loader-pointer traversal. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 65 4C 8B 24 25 60 00 00 00 }
        $signal_1 = { 4D 8B 6C 24 18 4D 8B 6D 30 }
        $signal_2 = { 4D 8B 75 30 49 8B 45 00 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_export_r11_name_ordinal_resolution : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for r11-based image offsets with export name and ordinal reads."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for r11-based image offsets with export name and ordinal reads. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 41 8B 43 3C 4C 01 D8 8B 88 88 00 00 00 }
        $signal_1 = { 45 8B 44 0B 20 4D 01 D8 }
        $signal_2 = { 43 0F B7 04 50 41 8B 04 83 4C 01 D8 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_hash_fnv1a32_seed_loop : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for the FNV-1a 32-bit seed, multiply/xor loop and hash comparison."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for the FNV-1a 32-bit seed, multiply/xor loop and hash comparison. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { B8 C5 9D 1C 81 0F B6 16 }
        $signal_1 = { 31 D0 69 C0 93 01 00 01 48 FF C6 }
        $signal_2 = { 84 D2 [0-4] 75 ?? 3B C7 0F 94 C2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_hash_jenkins_mix_fragments : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for Jenkins-style byte accumulation and shift/xor mixing."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for Jenkins-style byte accumulation and shift/xor mixing. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 0F B6 16 01 D0 89 C1 C1 E1 0A }
        $signal_1 = { 01 C8 89 C1 C1 E9 06 31 C8 }
        $signal_2 = { 89 C1 C1 E1 03 01 C8 C1 E8 0B }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_neighbor_stride_recovery : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for neighbor-stub strides with service-number reads and adjustment."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for neighbor-stub strides with service-number reads and adjustment. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 48 83 C1 20 66 81 39 4C 8B }
        $signal_1 = { 0F B7 41 04 66 85 C0 74 ?? }
        $signal_2 = { 44 0F B7 49 04 41 FF C9 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_syscall_shareddata_fallback : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for syscall register setup, shared-user-data checks and an interrupt fallback."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for syscall register setup, shared-user-data checks and an interrupt fallback. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 49 89 CA B8 ?? ?? 00 00 }
        $signal_1 = { F6 04 25 08 03 FE 7F 01 75 ?? }
        $signal_2 = { 0F 05 C3 CD 2E C3 90 90 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_rip_r15_image_export_probe : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for RIP-relative r15 discovery with PE export-directory offsets."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for RIP-relative r15 discovery with PE export-directory offsets. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 4C 8D 3D ?? ?? ?? ?? 4D 85 FF 74 ?? }
        $signal_1 = { 41 8B 47 3C 4C 01 F8 }
        $signal_2 = { 41 8B 97 88 00 00 00 4C 01 FA }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_relocation_dir64_type_dispatch : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for DIR64 relocation type extraction, offset masking and delta writes."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for DIR64 relocation type extraction, offset masking and delta writes. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 0F B7 0E 89 CA 66 C1 E9 0C }
        $signal_1 = { 66 83 F9 0A 75 ?? 81 E2 FF 0F 00 00 }
        $signal_2 = { 4C 01 24 17 48 83 C6 02 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_delay_import_descriptor_thunks : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for PE32+ delay-import directory access with descriptor and thunk copies."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for PE32+ delay-import directory access with descriptor and thunk copies. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 8B 88 F0 00 00 00 48 01 D9 }
        $signal_1 = { 8B 71 0C 48 01 DE 8B 79 10 48 01 DF }
        $signal_2 = { 48 8B 06 48 85 C0 74 ?? 48 89 07 48 83 C7 08 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_unicode_module_hash_ror9 : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for UTF-16 name reads with case folding and ROR9 accumulation."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for UTF-16 name reads with case folding and ROR9 accumulation. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { 0F B7 16 48 83 C6 02 66 85 D2 }
        $signal_1 = { 66 83 FA 61 72 ?? 66 83 EA 20 }
        $signal_2 = { C1 C8 09 01 D0 [1-3] 66 85 D2 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_x64_callpop_page_image_backscan : shellcode_x64 windows x64 attack_t1027_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instruction fragments for call/pop address discovery with page alignment and backwards MZ probing."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "shellcode_x64"
        mitre_attack = "T1027.007"
        false_positive_guardrail = "Disassemble and verify control flow, register use, image boundaries and provenance for call/pop address discovery with page alignment and backwards MZ probing. Legitimate loaders, JIT runtimes and analysis tools may share these fragments. Unordered raw-byte matches do not prove executable code or malicious intent."
    strings:
        $signal_0 = { E8 00 00 00 00 41 5F 49 83 EF 05 }
        $signal_1 = { 49 81 E7 00 F0 FF FF 41 81 3F 4D 5A 90 00 }
        $signal_2 = { 49 81 EF 00 10 00 00 [0-3] 41 81 3F 4D 5A 90 00 }
    condition:
        $signal_0 and $signal_1 and $signal_2
}
