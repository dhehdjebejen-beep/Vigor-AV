// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_wsh_stream_download_save : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a Windows script creating a file from an HTTP response stream."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Signed installers and update scripts may stream files; verify URL, destination, and signature."
    strings:
        $signal_a = "ADODB.Stream" ascii nocase
        $signal_b = "SaveToFile" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_web_request_execute : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects PowerShell web retrieval paired with process execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Deployment automation may retrieve and launch signed packages; validate source and hash policy."
    strings:
        $signal_a = "Invoke-WebRequest" ascii nocase
        $signal_b = "Start-Process" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_download_string_save : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects downloaded script text written to a file path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Bootstrap scripts may save fetched configuration; verify the endpoint and integrity checks."
    strings:
        $signal_a = "DownloadString" ascii nocase
        $signal_b = "Set-Content" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_certutil_decode_output_file : script_droppers cross_platform attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects certutil decoding data into an output file."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1140"
        false_positive_guardrail = "Certificate and installer workflows may decode artifacts; inspect the approved source and output path."
    strings:
        $signal_a = "certutil -decode" ascii nocase
        $signal_b = "output.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_url_retrieve_write : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Python URL retrieval paired with local file writing."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Package managers and backup utilities retrieve files; confirm TLS validation and destination."
    strings:
        $signal_a = "urlopen" ascii nocase
        $signal_b = "write(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_shell_curl_pipe_interpreter : script_droppers cross_platform attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a shell download command piped directly to a script interpreter."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Container provisioning sometimes uses this shortcut; require a trusted pinned source and review logs."
    strings:
        $signal_a = "curl" ascii nocase
        $signal_b = "| sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_vbscript_http_response_save : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects an HTTP response body written through a stream save operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Legacy update scripts may download installers; confirm trusted host and signature checks."
    strings:
        $signal_a = "responseBody" ascii nocase
        $signal_b = "SaveToFile" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_http_stream_drop : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects an Office-style HTTP object paired with a file stream save method."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Documented macro-based deployment can use these objects; validate macro signature and approval."
    strings:
        $signal_a = "MSXML2.XMLHTTP" ascii nocase
        $signal_b = "ADODB.Stream" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hta_activex_file_write : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects HTA ActiveX usage combined with a filesystem write operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Managed legacy HTA tools may write settings; verify publisher and origin zone."
    strings:
        $signal_a = "hta:application" ascii nocase
        $signal_b = "ActiveXObject" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_archive_extract_then_launch : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects archive extraction followed by process launch in a script."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Installers routinely extract and launch tools; verify package signature and installation context."
    strings:
        $signal_a = "Expand-Archive" ascii nocase
        $signal_b = "Start-Process" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_javascript_blob_download : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a browser blob download path paired with object URL creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Web applications legitimately generate downloads; inspect whether content is trusted and user initiated."
    strings:
        $signal_a = "createObjectURL" ascii nocase
        $signal_b = "download=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_installer_temp_write_execute : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a temporary-directory file write paired with immediate process launch."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Installers stage files in temporary directories; validate signer, parent process, and cleanup."
    strings:
        $signal_a = "\\AppData\\Local\\Temp" ascii nocase
        $signal_b = "CreateProcess" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wsh_http_stream_write : script_droppers windows attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs WinHTTP script retrieval with binary response handling."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Enterprise scripts fetch updates; verify source host and artifact integrity."
    strings:
        $signal_a = "WinHttp.WinHttpRequest.5.1" ascii nocase
        $signal_b = "responseBody" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_bits_download_launch : script_droppers windows attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PowerShell BITS transfers with process launch."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Deployment scripts may launch downloaded packages; verify hashes and signature."
    strings:
        $signal_a = "Start-BitsTransfer" ascii nocase
        $signal_b = "Start-Process" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_shell_wget_python_pipe : script_droppers linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Wget retrieval with a Python interpreter pipe."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Provisioning scripts may pipe trusted content; verify pinned source and review fetched code."
    strings:
        $signal_a = "wget" ascii nocase
        $signal_b = "| python" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_requests_binary_write : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Python HTTP retrieval with binary file opening."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Download clients save files normally; verify destination and subsequent execution."
    strings:
        $signal_a = "requests.get(" ascii nocase
        $signal_b = "open(destination, \"wb\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_node_https_file_stream : script_droppers cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Node HTTPS retrieval with local file stream creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Package clients stream files normally; inspect origin, integrity, and launch behavior."
    strings:
        $signal_a = "https.get(" ascii nocase
        $signal_b = "createWriteStream(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_office_urlmon_file_drop : script_droppers windows attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Office macro auto-entry with URLMon file download."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Signed document workflows may retrieve assets; validate macro signer and endpoint."
    strings:
        $signal_a = "AutoOpen" ascii nocase
        $signal_b = "URLDownloadToFile" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_base64_file_write : script_droppers windows attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs decoded Base64 with direct file byte output."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1140"
        false_positive_guardrail = "Installers may embed assets; verify decoded file and later execution."
    strings:
        $signal_a = "FromBase64String" ascii nocase
        $signal_b = "WriteAllBytes" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jscript_binary_stream_save : script_droppers windows attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs JScript binary stream serialization with file output."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Legacy automation may serialize binary data; verify caller and saved content."
    strings:
        $signal_a = "BinaryWrite" ascii nocase
        $signal_b = "SaveToFile" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_vba_xmlhttp_temp_launch : script_droppers windows attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Office HTTP retrieval with temporary path selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1105"
        false_positive_guardrail = "Office integrations may fetch documents; verify URL and destination contents."
    strings:
        $signal_a = "MSXML2.ServerXMLHTTP" ascii nocase
        $signal_b = "Environ(\"TEMP\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_osascript_shell_download : script_droppers macos attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs AppleScript shell execution with a download command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "script_droppers"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Managed Mac deployment may download packages; verify signature and operator."
    strings:
        $signal_a = "do shell script" ascii nocase
        $signal_b = "curl -o" ascii nocase
    condition:
        $signal_a and $signal_b
}
