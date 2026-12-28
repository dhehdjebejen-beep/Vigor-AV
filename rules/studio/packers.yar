// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_upx_section_markers : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Recognizes the paired UPX section naming markers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Benign UPX-packed utilities may contain both section labels."
    strings:
        $signal_a = "UPX0" ascii nocase
        $signal_b = "UPX1" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_upx_signature_and_stub : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Recognizes a UPX signature alongside its loader stub marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legitimately compressed UPX binaries are expected to match."
    strings:
        $signal_a = "UPX!" ascii nocase
        $signal_b = "UPX0" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_aspack_section_and_stub : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an ASPack section label with a memory-protection API observation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Commercial ASPack-protected software can produce this pair; static co-occurrence does not prove execution."
    strings:
        $signal_a = ".aspack" ascii nocase
        $signal_b = "VirtualProtect" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_mpress_section_and_marker : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies MPRESS section naming with its companion marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Known MPRESS-packed applications may match these sections."
    strings:
        $signal_a = ".MPRESS1" ascii nocase
        $signal_b = ".MPRESS2" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_petite_packer_markers : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Petite section label with a memory-protection API observation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legitimate Petite-packed software can match; verify provenance and unpacked content."
    strings:
        $signal_a = ".petite" ascii nocase
        $signal_b = "VirtualProtect" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_fsg_section_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Finds FSG packer section labels commonly seen together."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "FSG-protected legacy programs can match this signature."
    strings:
        $signal_a = "FSG!" ascii nocase
        $signal_b = ".fsg" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_themida_marker_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies paired Themida protection markers in PE files."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Commercially protected Themida or WinLicense software may match."
    strings:
        $signal_a = "Themida" ascii nocase
        $signal_b = "WinLicense" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_enigma_protector_markers : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies two Enigma Protector identification strings."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legitimate Enigma-protected applications can contain these names."
    strings:
        $signal_a = "Enigma Protector" ascii nocase
        $signal_b = "Enigma Virtual Box" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_vmprotect_marker_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a VMProtect section label with its SDK identification marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Commercial VMProtect-protected software can match; these are co-occurring labels, not evidence of malicious intent."
    strings:
        $signal_a = ".vmp0" ascii nocase
        $signal_b = "VMProtectSDK" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_pecompact_section_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Finds paired PECompact section and runtime identifiers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legacy PECompact-compressed programs can contain these markers."
    strings:
        $signal_a = "PEC2" ascii nocase
        $signal_b = ".pec1" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_shrinker_section_markers : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Recognizes paired Shrinker section labels in executable files."
        date = "2026-12-02"
        version = "2.0"
        severity = "low"
        severity_weight = 25
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Old Shrinker-packed utilities may match this lower-confidence signature."
    strings:
        $signal_a = "Shrinker" ascii nocase
        $signal_b = ".shrink" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_upx_signature_and_secondary_section : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a UPX signature with its secondary section marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Benign UPX-packed utilities may contain the signature and section pair."
    strings:
        $signal_a = "UPX!" ascii nocase
        $signal_b = "UPX1" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_nspack_section_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies paired NSPack section labels."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "NSPack can protect legitimate software; verify publisher and unpacked content."
    strings:
        $signal_a = ".nsp0" ascii nocase
        $signal_b = ".nsp1" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_upack_section_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies UPack section and loader markers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "UPack compression is dual use; inspect the unpacked program and signer."
    strings:
        $signal_a = ".UPack" ascii nocase
        $signal_b = "UPack v" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_meW_section_loader : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies MEW section and packer branding."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legacy compressed utilities can match; confirm program provenance."
    strings:
        $signal_a = "MEW11" ascii nocase
        $signal_b = "MEW packer" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_yoda_protector_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies Yoda protector branding and section labels."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Commercial protection can use these labels; verify licensing and signer."
    strings:
        $signal_a = "yoda protector" ascii nocase
        $signal_b = ".yP0" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_telock_section_loader : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies tElock loader and section labels."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Protected commercial applications may match; inspect the signed distribution."
    strings:
        $signal_a = "tElock v" ascii nocase
        $signal_b = ".teLock" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_pelock_protector_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies PELock protector and section labels."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Licensing software may use PELock; verify the publisher and original package."
    strings:
        $signal_a = "PELock Protector" ascii nocase
        $signal_b = ".pelock" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_obsidium_protector_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies Obsidium runtime and section labels."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Legitimate licensing wrappers use Obsidium; confirm the vendor."
    strings:
        $signal_a = "Obsidium Protector" ascii nocase
        $signal_b = ".obsidium" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_armadillo_protector_pair : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies Armadillo protection and runtime identifiers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Armadillo is a commercial protector; review the unpacked application."
    strings:
        $signal_a = "Armadillo" ascii nocase
        $signal_b = "Silicon Realms" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_dotnet_confuser_resource : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies ConfuserEx protection and resource identifiers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Managed software may be protected legitimately; inspect assembly provenance."
    strings:
        $signal_a = "ConfuserEx" ascii nocase
        $signal_b = "ConfusedByAttribute" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}

rule vigor_dotnet_smartassembly_resource : packers windows attack_t1027_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Identifies SmartAssembly protection and resource identifiers."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "packers"
        mitre_attack = "T1027.002"
        false_positive_guardrail = "Commercial .NET applications use SmartAssembly; verify product and signer."
    strings:
        $signal_a = "SmartAssembly" ascii nocase
        $signal_b = "PoweredByAttribute" ascii nocase
        $pe_header = { 4D 5A }
    condition:
        $pe_header at 0 and $signal_a and $signal_b
}
