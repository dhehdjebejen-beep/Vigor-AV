// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_encoded_command_with_hidden_window : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects encoded PowerShell launched with a hidden window."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Administrative wrappers may use encoded commands; review the parent process and script source."
    strings:
        $signal_a = "-EncodedCommand" ascii nocase
        $signal_b = "-WindowStyle Hidden" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_base64_decode_with_dynamic_invoke : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a script that decodes Base64 and dynamically invokes the result."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Deployment tools may decode trusted configuration; confirm the decoded content and origin."
    strings:
        $signal_a = "FromBase64String" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_download_string_with_expression : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects downloaded text passed directly to a PowerShell expression evaluator."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Some controlled bootstrap tools fetch scripts; validate the URL and signer."
    strings:
        $signal_a = "DownloadString" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_reflection_assembly_loader : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects reflective assembly loading paired with dynamic method invocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Instrumentation and managed application loaders may use reflection; inspect the full command line."
    strings:
        $signal_a = "Assembly]::Load" ascii nocase
        $signal_b = "GetDelegateForFunctionPointer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_character_join_command_rebuild : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects command reconstruction using character conversion and array joining."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Configuration scripts sometimes construct strings dynamically; require an encoded or hidden execution context."
    strings:
        $signal_a = "[char]" ascii nocase
        $signal_b = "-join" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_format_operator_command_rebuild : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects obfuscated command assembly using format substitution and invocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "PowerShell automation may use format strings; inspect whether the formatted value is executed."
    strings:
        $signal_a = "-f $(" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gzip_decode_with_scriptblock : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects compressed content decompressed into a dynamic script block."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Backup or software deployment code can decompress scripts; verify the archive source and signature."
    strings:
        $signal_a = "GzipStream" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_securestring_plaintext_recovery : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects protected text converted back to plaintext for dynamic execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Credential-management utilities may convert secure strings; inspect the data source and call chain."
    strings:
        $signal_a = "SecureStringToBSTR" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_amsi_reflection_tampering : powershell_obfuscation windows attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects reflection targeting an AMSI scan interface with memory modification."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Security research and endpoint testing tools may probe AMSI; verify authorization and signer."
    strings:
        $signal_a = "AmsiScanBuffer" ascii nocase
        $signal_b = "VirtualProtect" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_scriptblock_logging_disable : powershell_obfuscation windows attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the script block logging policy value name with an explicit zero-value assignment option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Policy-management scripts may configure this setting; confirm the option applies to this value and verify the approved change."
    strings:
        $signal_a = "EnableScriptBlockLogging" ascii nocase
        $signal_b = "-Value 0" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_token_split_reassembly : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects split command tokens reassembled before invocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Text processing scripts can split strings; assess nearby dynamic execution behavior."
    strings:
        $signal_a = "-split" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hidden_encoded_download_chain : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a hidden PowerShell process combining encoded input and network retrieval."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Signed enterprise bootstrap scripts may use this pattern; verify endpoint and deployment records."
    strings:
        $signal_a = "-EncodedCommand" ascii nocase
        $signal_b = "DownloadString" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_deflate_memory_scriptblock : powershell_obfuscation windows attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs in-memory decompression with script block creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1140"
        false_positive_guardrail = "Deployment wrappers may decompress scripts; validate source and decoded content."
    strings:
        $signal_a = "DeflateStream" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_xor_byte_scriptblock : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs byte XOR reconstruction with script block creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Cryptographic examples can reconstruct bytes; inspect the resulting script."
    strings:
        $signal_a = "-bxor" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_unicode_decode_dynamic_invoke : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Unicode decoding with dynamic PowerShell evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Trusted migration wrappers may decode text; validate what is evaluated."
    strings:
        $signal_a = "Unicode.GetString" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_replace_command_scriptblock : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs token replacement with dynamic script block creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Templating tools may use this pair; inspect substitutions and input trust."
    strings:
        $signal_a = ".Replace(" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_json_embedded_scriptblock : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs JSON deserialization with dynamic script block creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Configuration-driven automation may load scripts; validate JSON origin and script content."
    strings:
        $signal_a = "ConvertFrom-Json" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_numeric_array_command_rebuild : powershell_obfuscation windows attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs numeric byte reconstruction with character string joining."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1140"
        false_positive_guardrail = "Text conversion utilities may reconstruct strings; inspect whether the result is executed."
    strings:
        $signal_a = "Convert]::ToInt32" ascii nocase
        $signal_b = "-join" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ps_policy_cache_tamper : powershell_obfuscation windows attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PowerShell policy cache access with logging configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Policy diagnostics may inspect the cache; confirm whether logging is disabled."
    strings:
        $signal_a = "cachedGroupPolicySettings" ascii nocase
        $signal_b = "EnableScriptBlockLogging" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_runspace_encoded_loader : powershell_obfuscation windows attack_t1059_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PowerShell runspace creation with Base64 decoding."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1059.001"
        false_positive_guardrail = "Automation hosts may decode trusted data; verify the script added to the runspace."
    strings:
        $signal_a = "RunspaceFactory" ascii nocase
        $signal_b = "FromBase64String" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_environment_token_invocation : powershell_obfuscation windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs environment string slicing with expression evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "powershell_obfuscation"
        mitre_attack = "T1027"
        false_positive_guardrail = "Administrative scripts may build command names; inspect the reconstructed value."
    strings:
        $signal_a = "$env:ComSpec[" ascii nocase
        $signal_b = "Invoke-Expression" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hex_decode_scriptblock : powershell_obfuscation windows attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs hexadecimal byte conversion with dynamic script creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "powershell_obfuscation"
        mitre_attack = "T1140"
        false_positive_guardrail = "Encoded deployment content may be trusted; validate origin and decoded script."
    strings:
        $signal_a = "ToByte($_,16)" ascii nocase
        $signal_b = "ScriptBlock]::Create" ascii nocase
    condition:
        $signal_a and $signal_b
}
