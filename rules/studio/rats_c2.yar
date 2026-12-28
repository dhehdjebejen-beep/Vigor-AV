// Phase 2.3 correlated byte indicators; review contextual guardrails.

rule vigor_rat_http_session_command : rats_c2 windows attack_t1071_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP requests, session headers, and command-interpreter arguments in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved remote administration and software deployment may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpOpenRequest" ascii wide nocase
        $signal_1 = "X-Session-ID:" ascii wide nocase
        $signal_2 = "cmd.exe /c" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_url_periodic_process : rats_c2 windows attack_t1071_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates URL retrieval, beacon timing configuration, and process dispatch in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed update and remote-management agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "InternetOpenUrlW" ascii wide nocase
        $signal_1 = "beacon_interval" ascii wide nocase
        $signal_2 = "CreateProcessW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_dns_txt_process : rats_c2 windows attack_t1071_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates DNS TXT requests and process dispatch in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.004"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized DNS diagnostics and management tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "DnsQuery_W" ascii wide nocase
        $signal_1 = "DNS_TYPE_TEXT" ascii wide nocase
        $signal_2 = "CreateProcessW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_websocket_shell_pipe : rats_c2 windows attack_t1071_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates WebSocket input, anonymous pipes, and process creation in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved browser terminals and remote support software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpWebSocketReceive" ascii wide nocase
        $signal_1 = "CreatePipe" ascii wide nocase
        $signal_2 = "CreateProcessW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_socket_shell_pipe : rats_c2 windows attack_t1095 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates socket connections, pipes, and command-interpreter references in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1095"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized remote shells and terminal management may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "connect" ascii wide nocase
        $signal_1 = "CreatePipe" ascii wide nocase
        $signal_2 = "cmd.exe" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_namedpipe_process_channel : rats_c2 windows attack_t1090_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates named-pipe server creation, client acceptance, and process dispatch in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1090.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed local IPC brokers and enterprise management may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "CreateNamedPipeW" ascii wide nocase
        $signal_1 = "ConnectNamedPipe" ascii wide nocase
        $signal_2 = "CreateProcessW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_keyboard_capture : rats_c2 windows attack_t1056_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP submission, keyboard polling, and foreground-window inspection in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1056.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized accessibility, hotkey, and remote-support tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "HttpSendRequestW" ascii wide nocase
        $signal_1 = "GetAsyncKeyState" ascii wide nocase
        $signal_2 = "GetForegroundWindow" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_screen_capture : rats_c2 windows attack_t1113 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP upload and paired screen-bitmap capture APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1113"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved screen-sharing and support applications may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpWriteData" ascii wide nocase
        $signal_1 = "BitBlt" ascii wide nocase
        $signal_2 = "GetDIBits" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_camera_capture : rats_c2 windows attack_t1125 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates network response handling and camera-capture APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1125"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed video-conferencing and remote-support clients may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpReceiveResponse" ascii wide nocase
        $signal_1 = "capCreateCaptureWindow" ascii wide nocase
        $signal_2 = "capGetDriverDescription" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_socket_audio_capture : rats_c2 windows attack_t1123 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates socket input and buffered audio recording APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1123"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved voice communication and remote-assistance software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WSARecv" ascii wide nocase
        $signal_1 = "waveInOpen" ascii wide nocase
        $signal_2 = "waveInAddBuffer" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_ftp_file_management : rats_c2 windows attack_t1071_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates FTP download, FTP upload, and local file deletion APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.002"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved file synchronization and FTP administration tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "FtpGetFileW" ascii wide nocase
        $signal_1 = "FtpPutFileW" ascii wide nocase
        $signal_2 = "DeleteFileW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_token_process : rats_c2 windows attack_t1134_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP input, token duplication, and alternate-token process creation in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1134.002"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed service brokers and remote administration may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpReadData" ascii wide nocase
        $signal_1 = "CreateProcessAsUserW" ascii wide nocase
        $signal_2 = "DuplicateTokenEx" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_socket_process_control : rats_c2 windows attack_t1057 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates socket output, process enumeration, and process termination APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1057"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved process monitors and remote task managers may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WSASend" ascii wide nocase
        $signal_1 = "EnumProcesses" ascii wide nocase
        $signal_2 = "TerminateProcess" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_socket_service_control : rats_c2 windows attack_t1569_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates socket input, service-manager access, and service start APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1569.002"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized service orchestration and monitoring agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WSARecv" ascii wide nocase
        $signal_1 = "OpenSCManagerW" ascii wide nocase
        $signal_2 = "StartServiceW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_hidden_desktop : rats_c2 windows attack_t1564_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP requests and alternate-desktop creation and attachment in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1564.003"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved kiosk, isolation, and remote-support software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpSendRequest" ascii wide nocase
        $signal_1 = "CreateDesktopW" ascii wide nocase
        $signal_2 = "SetThreadDesktop" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_http_clipboard_collection : rats_c2 windows attack_t1115 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates network writes and paired clipboard-open/read APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1115"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized clipboard synchronization and remote desktops may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "InternetWriteFile" ascii wide nocase
        $signal_1 = "GetClipboardData" ascii wide nocase
        $signal_2 = "OpenClipboard" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_encrypted_http_delay : rats_c2 windows attack_t1573_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP connections, encryption, and delayed polling APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1573.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed encrypted telemetry and update clients may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "WinHttpConnect" ascii wide nocase
        $signal_1 = "BCryptEncrypt" ascii wide nocase
        $signal_2 = "Sleep" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_rat_dns_encoded_delay : rats_c2 windows attack_t1071_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates DNS queries, binary-to-text encoding, and delayed polling APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "rats_c2"
        mitre_attack = "T1071.004"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved DNS diagnostics and encoded status reporting may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "DnsQuery_A" ascii wide nocase
        $signal_1 = "CryptBinaryToStringA" ascii wide nocase
        $signal_2 = "Sleep" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}
