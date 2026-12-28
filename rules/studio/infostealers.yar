// Phase 2.3 correlated byte indicators; review contextual guardrails.

rule vigor_stealer_chromium_password_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates browser password-query, DPAPI recovery, and HTTP upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved browser migration and forensic recovery tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "SELECT origin_url, username_value, password_value FROM logins" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_chromium_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted browser-cookie query, DPAPI recovery, and network-write APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized cookie migration and profile backup software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "SELECT host_key, name, encrypted_value FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_edge_profile_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Edge profile paths, password-column names, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; enterprise Edge profile migration and signed backup agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $signal_1 = "password_value" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_chromium_card_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted payment-card fields, DPAPI recovery, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved payment-data migration with explicit user consent may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "card_number_encrypted" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_gecko_password_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko password fields, NSS decryption, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed password importers and incident-response utilities may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "encryptedPassword" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "HttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_gecko_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko cookie tables, cookie extraction columns, and network writes in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved cookie/profile synchronization and debugging software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "moz_cookies" ascii wide nocase
        $signal_1 = "SELECT host, name, value" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_credential_blob_upload : infostealers windows attack_t1555_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates credential enumeration, credential-blob access, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.004"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; credential managers and approved credential-migration agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "CredEnumerateW" ascii wide nocase
        $signal_1 = "CredentialBlob" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_vault_authenticator_upload : infostealers windows attack_t1555_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates vault item retrieval, authenticator fields, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.004"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed vault-recovery or credential-migration tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "VaultGetItem" ascii wide nocase
        $signal_1 = "Authenticator" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_rdcman_secret_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates RDCMan settings, protected-data recovery, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized remote-desktop configuration migration may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "RDCMan.settings" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_winscp_session_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates WinSCP stored-session paths, password fields, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved WinSCP session backup and migration utilities may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "Software\\Martin Prikryl\\WinSCP 2\\Sessions" ascii wide nocase
        $signal_1 = "Password" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_filezilla_site_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates FileZilla site configuration, encoding references, and network writes in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed FTP configuration migration and backup tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "FileZilla\\sitemanager.xml" ascii wide nocase
        $signal_1 = "base64" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_putty_proxy_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates PuTTY session configuration, proxy-secret fields, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized PuTTY session synchronization agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "Software\\SimonTatham\\PuTTY\\Sessions" ascii wide nocase
        $signal_1 = "ProxyPassword" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_wallet_file_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates wallet database names, file enumeration, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; user-approved wallet backup and recovery software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "wallet.dat" ascii wide nocase
        $signal_1 = "FindFirstFileW" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_extension_storage_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates wallet extension identity, local extension storage, and upload APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized extension-profile migration and forensic tooling may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide nocase
        $signal_1 = "Local Extension Settings" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_messenger_session_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates messenger session paths, file access, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved messenger session migration and backup software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "Telegram Desktop\\tdata" ascii wide nocase
        $signal_1 = "CreateFileW" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_chat_protected_token : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates chat local-storage paths, protected-token prefixes, and DPAPI recovery in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; authorized incident response and account recovery tools may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "discord\\Local Storage\\leveldb" ascii wide nocase
        $signal_1 = "dQw4w9WgXcQ:" ascii wide nocase
        $signal_2 = "CryptUnprotectData" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_game_session_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates game login configuration, session-file prefixes, and network writes in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; signed game-client repair and profile backup software may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "Steam\\config\\loginusers.vdf" ascii wide nocase
        $signal_1 = "ssfn" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_stealer_vpn_config_upload : infostealers windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates VPN configuration paths, credential-file directives, and HTTP submission APIs in PE bytes."
        date = "2026-12-03"
        version = "2.3"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify signer, provenance, call flow, and destinations; approved VPN configuration backup and deployment agents may contain this combination. Co-occurrence alone does not prove collection, command execution, or exfiltration."
    strings:
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
        $signal_0 = "OpenVPN\\config" ascii wide nocase
        $signal_1 = "auth-user-pass" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-eight correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_login_key_bundle : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium login-store access, local encryption-key handling, and external transfer markers."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm the signer and whether browser profile data is sent outside the host; migration utilities can read these stores."
    strings:
        $signal_0 = "User Data\\Profile 1\\Login Data" ascii wide nocase
        $signal_1 = "os_crypt.encrypted_key" ascii wide nocase
        $signal_2 = "upload-profile=browser-login" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cookie_sync : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Chromium cookie-store access with decryption and a remote sync marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Inspect process provenance and destination telemetry; browser backup products may handle cookie stores."
    strings:
        $signal_0 = "Network\\Cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "sync-cookie-jar=profile-copy" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_firefox_logins_json_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Firefox login database and key metadata with an external export marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check profile ownership, signer, and network destinations; profile migration can copy these files."
    strings:
        $signal_0 = "Firefox\\Profiles\\cert9.db" ascii wide nocase
        $signal_1 = "Firefox\\Profiles\\pkcs11.txt" ascii wide nocase
        $signal_2 = "export-auth-records=firefox-profile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_firefox_cookie_database_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Firefox cookie database access with profile-key lookup and remote transfer evidence."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review whether browser state leaves the endpoint; enterprise migration may package profile data."
    strings:
        $signal_0 = "Firefox\\Profiles\\cookies.sqlite" ascii wide nocase
        $signal_1 = "Firefox\\Profiles\\key4.db" ascii wide nocase
        $signal_2 = "transfer-browser-state=firefox-cookie" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_edge_profile_vault_copy : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Edge profile credential stores with operating-system secret recovery and transfer."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Validate the process signer and destination; authorized profile migration can access Edge credential databases."
    strings:
        $signal_0 = "Microsoft\\Edge\\User Data\\Default\\Login Data" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "stage-edge-profile=credential-store" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_brave_wallet_extension_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Brave extension profile with local-state key handling and an export marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect extension IDs and transfer behavior; browser backup tools may copy extension state."
    strings:
        $signal_0 = "BraveSoftware\\Brave-Browser\\User Data\\Local State" ascii wide nocase
        $signal_1 = "BraveSoftware\\Brave-Browser\\User Data\\Default\\Local Extension Settings" ascii wide nocase
        $signal_2 = "export-extension-state=brave-profile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_payment_autofill_collection : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates browser payment autofill fields with profile-key access and remote collection."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review data-flow and endpoint ownership; payment autofill databases may be accessed by migration software."
    strings:
        $signal_0 = "credit_cards" ascii wide nocase
        $signal_1 = "Web Data" ascii wide nocase
        $signal_2 = "collect-payment-profile=browser-copy" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_password_manager_extension_dump : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a password-manager extension store with browser key metadata and export behavior."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check extension identity, user approval, and transfer destination; password-manager backups may read extension data."
    strings:
        $signal_0 = "Local Extension Settings\\password-manager" ascii wide nocase
        $signal_1 = "os_crypt.encrypted_key" ascii wide nocase
        $signal_2 = "export-extension-vault=browser-profile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_opera_login_store_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Opera login storage, decryption support, and a profile-transfer marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify publisher and destination; browser roaming and migration tools can transfer login databases."
    strings:
        $signal_0 = "Opera Software\\Opera Stable\\Login Data" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "transfer-opera-profile=login-records" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_vivaldi_cookie_key_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Vivaldi cookie storage with local-state key handling and an external export marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review process identity and network activity; Vivaldi profile synchronization may touch these paths."
    strings:
        $signal_0 = "Vivaldi\\User Data\\Default\\Network\\Cookies" ascii wide nocase
        $signal_1 = "Vivaldi\\User Data\\Local State" ascii wide nocase
        $signal_2 = "export-vivaldi-session=cookie-copy" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_master_key_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Gecko key database with credential records and a profile-transfer marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check product versions, process signer, and transfer destination; profile conversion tools may read legacy stores."
    strings:
        $signal_0 = "profiles.ini" ascii wide nocase
        $signal_1 = "signons.sqlite" ascii wide nocase
        $signal_2 = "transfer-gecko-secrets=profile-copy" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_session_cookie_replay_bundle : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs session-cookie storage, browser profile enumeration, and an external replay-bundle marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Inspect whether session data is exported and which process accesses it; browser sync clients may inspect profile state."
    strings:
        $signal_0 = "Network\\Cookies" ascii wide nocase
        $signal_1 = "User Data\\Local State" ascii wide nocase
        $signal_2 = "bundle-session-state=browser-cookie" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-nine correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_appbound_key_recovery : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium app-bound key state with elevation-service access and HTTP submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify signer, COM activation context, user consent, and destination; browser maintenance tools may access app-bound key metadata. API names alone do not establish decryption or export."
    strings:
        $signal_0 = "app_bound_encrypted_key" ascii wide nocase
        $signal_1 = "IElevator" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_v20_cookie_recovery : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates v20 cookie encryption records with AES-GCM decryption and request-body upload."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Inspect query construction and data flow into network writes; cookie migration and debugging tools may contain these strings. No real cookie values or secrets are scanned by this fixture."
    strings:
        $signal_0 = "encrypted_value LIKE 'v20%'" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_nss_login_submission : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS login-slot authentication, secret recovery, and request-body transmission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm browser profile ownership, module signer, user action, and destination; authorized password importers may use NSS and networking. Static APIs do not establish a call chain."
    strings:
        $signal_0 = "PK11_GetInternalKeySlot" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_formhistory_submission : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko form-history storage with autofill field extraction and network writes."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Check the field scope and transfer destination; browser backup and migration products may read form history. Confirm actual collection before attributing credential theft."
    strings:
        $signal_0 = "formhistory.sqlite" ascii wide nocase
        $signal_1 = "moz_formhistory" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_sessionstore_submission : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko recovery-session storage with Mozilla LZ4 framing and HTTP upload."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review session-data access and egress telemetry; crash recovery and authorized profile synchronization use session storage. This rule does not decompress or inspect saved sessions."
    strings:
        $signal_0 = "sessionstore-backups" ascii wide nocase
        $signal_1 = "mozLz40" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_edge_appbound_elevation_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Edge elevation-service access, app-bound key state, and request-body upload."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Validate the signed process, elevation-service caller, and destination; enterprise profile tools can use related APIs. Co-occurrence does not establish a successful protection bypass."
    strings:
        $signal_0 = "MicrosoftEdgeElevationService" ascii wide nocase
        $signal_1 = "app_bound_encrypted_key" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_password_notes_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium password-note storage, encrypted note values, and network writes."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check database queries, user approval, and network destination; password synchronization and migration may access notes. Confirm data flow and actual access separately."
    strings:
        $signal_0 = "password_notes" ascii wide nocase
        $signal_1 = "value_encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_token_service_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium token-service storage with protected token values and HTTP writes."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Review token scope, profile access, process signer, and egress; browser identity components legitimately synchronize token state. String matches do not prove usable token extraction."
    strings:
        $signal_0 = "token_service" ascii wide nocase
        $signal_1 = "encrypted_token" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_iban_value_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates local IBAN autofill storage with encrypted value columns and upload APIs."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Inspect user consent, database queries, and destination; approved autofill migration may handle bank-account metadata. This signature is an indicator rather than proof of financial-data theft."
    strings:
        $signal_0 = "local_ibans" ascii wide nocase
        $signal_1 = "value_encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_pkcs11_key_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS private-key enumeration, private-key export, and network writes."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify certificate-management authorization and destination; approved certificate backup can export private keys. Static export and networking APIs do not demonstrate connected execution."
    strings:
        $signal_0 = "PK11_ListPrivKeysInSlot" ascii wide nocase
        $signal_1 = "PK11_ExportDERPrivateKeyInfo" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_bound_session_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium bound-session state, wrapped binding keys, and HTTP writes."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check browser version, process signer, profile access, and network destination; legitimate session management may use these fields. This rule does not validate or unwrap any session key."
    strings:
        $signal_0 = "bound_session_credentials" ascii wide nocase
        $signal_1 = "wrapped_binding_key" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-ten correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_account_login_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates account-scoped Chromium login storage with password values and request-body upload."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify profile ownership, database queries, process signer, user approval, and destination; authorized migration can access account stores. APIs alone do not establish credential export."
    strings:
        $signal_0 = "Login Data For Account" ascii wide nocase
        $signal_1 = "password_value" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_account_token_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates account-token storage with DPAPI recovery and HTTP body writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Check token table access and actual data flow into requests; browser identity and migration tools may use these APIs. Static co-occurrence does not show successful decryption."
    strings:
        $signal_0 = "Account Web Data" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cvc_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates stored local-card security codes with encrypted values and network writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Inspect database access, user consent, and destination; approved browser synchronization may handle payment metadata. No actual financial data is included in the synthetic fixtures."
    strings:
        $signal_0 = "local_stored_cvc" ascii wide nocase
        $signal_1 = "value_encrypted" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_masked_card_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates server-card metadata with masked card records and HTTP body writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Review the collected fields and upload destination; legitimate payment synchronization can read server-card metadata. This is a collection indicator rather than proof of credential theft."
    strings:
        $signal_0 = "masked_credit_cards" ascii wide nocase
        $signal_1 = "server_card_metadata" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_key4_private_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko key storage with NSS private-key table access and HTTP submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm profile access, certificate-management authorization, signer, and destination; approved backup can inspect key databases. Presence of key metadata does not demonstrate recovered secrets."
    strings:
        $signal_0 = "key4.db" ascii wide nocase
        $signal_1 = "nssPrivate" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_permissions_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko permission and cookie tables with network writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review database queries and request-body contents; profile synchronization and privacy tools can handle permissions and cookies. Byte matches do not prove a stolen or replayed session."
    strings:
        $signal_0 = "moz_perms" ascii wide nocase
        $signal_1 = "moz_cookies" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_creditcard_decrypt_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko form-autofill card storage with encrypted card fields and upload APIs."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Inspect profile ownership, consent, decoding logic, and destination; authorized form-autofill migration can use the same records. Static strings do not prove payment-data recovery."
    strings:
        $signal_0 = "autofill-profiles.json" ascii wide nocase
        $signal_1 = "cc-number-encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_extension_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates extension cookie storage with encrypted cookie values and request-body writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check extension identity, queried profiles, and destination; approved browser backup tools may collect extension cookies. Co-occurrence does not establish exfiltration or replay."
    strings:
        $signal_0 = "Extension Cookies" ascii wide nocase
        $signal_1 = "encrypted_value" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_sync_refresh_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium sync state with refresh-token fields and network writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Validate profile ownership, token scope, process signer, and egress; legitimate synchronization components store refresh state. This rule does not decode LevelDB records or demonstrate usable token extraction."
    strings:
        $signal_0 = "Sync Data/LevelDB" ascii wide nocase
        $signal_1 = "refresh_token" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_edge_wallet_payment_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Edge wallet state with encrypted card fields and upload APIs."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Review database queries, user approval, and destination; Edge payment migration may use these records. A static signature does not prove access to card values or a network transfer."
    strings:
        $signal_0 = "Microsoft/Edge/User Data" ascii wide nocase
        $signal_1 = "card_number_encrypted" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_extension_login_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Gecko extension credential store with encrypted passwords and network writes."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check extension provenance, database contents, consent, and destination; authorized profile export can handle extension credentials. The rule does not decrypt records or establish a connected call chain."
    strings:
        $signal_0 = "extension-logins.json" ascii wide nocase
        $signal_1 = "encryptedPassword" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-eleven correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_action_password_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a login action/password query, CNG decryption, and network-write capability in PE bytes."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signer, query execution, decryption call flow, and destination; approved browser migration can use these APIs. PE string co-occurrence does not establish credential recovery or exfiltration."
    strings:
        $signal_0 = "SELECT action_url, username_value, password_value FROM logins" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_partition_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates partitioned-cookie schema fields with network submission capability in PE bytes."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Inspect the cookie-store query and destination telemetry; partitioned-cookie backup or browser code may contain these fields. Static schema and API observations cannot prove session theft or replay."
    strings:
        $signal_0 = "top_frame_site_key" ascii wide nocase
        $signal_1 = "encrypted_value" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_appbound_service_decrypt : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chrome elevation service use, its app-bound key field, and network-write capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review service access, caller identity, key handling, and network destinations; browser components and diagnostics may contain these strings. Co-occurrence does not establish an elevation or decryption operation."
    strings:
        $signal_0 = "GoogleChromeElevationService" ascii wide nocase
        $signal_1 = "app_bound_encrypted_key" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_sync_entity_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted sync-password schema descriptors with network submission capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the process publisher, synchronization configuration, and destination; legitimate sync implementations can contain these fields. A static match does not show recovered passwords or unauthorized transfer."
    strings:
        $signal_0 = "password_specifics_encrypted" ascii wide nocase
        $signal_1 = "encryption_key_name" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_pkcs11_slot_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS slot authentication and login decryption with network-write capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect NSS authentication context and data destinations; authorized password recovery and browser tools may use these APIs. Presence alone does not prove decryption succeeded or sensitive data left the host."
    strings:
        $signal_0 = "PK11_Authenticate" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_primary_password_check_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Gecko primary-password metadata query, NSS password checking, and network submission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm the database owner, primary-password workflow, and destination; consented recovery software may contain these observations. Static bytes do not establish password validation or credential export."
    strings:
        $signal_0 = "SELECT item1, item2 FROM metadata WHERE id = 'password'" ascii wide nocase
        $signal_1 = "PK11_CheckUserPassword" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_bearer_token_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Firefox account storage and OAuth token fields with network-write capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Review Firefox account ownership, file access telemetry, and network targets; account synchronization and backup can reference this state. This signature does not validate token contents or unauthorized use."
    strings:
        $signal_0 = "signedInUser.json" ascii wide nocase
        $signal_1 = "oauthTokens" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_oauth_account_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates browser account OAuth token schema fields with network submission capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Inspect schema usage, decryption flow, and destination ownership; browser account services may legitimately include these fields. Static co-occurrence does not establish token recovery or account compromise."
    strings:
        $signal_0 = "account_id" ascii wide nocase
        $signal_1 = "refresh_token_encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_session_cookie_query_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Gecko cookie query and origin-attribute field with network-write capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify the cookie database owner, process signer, and outbound destination; migration and testing tools can query these columns. The rule does not demonstrate session replay or unauthorized collection."
    strings:
        $signal_0 = "SELECT host, name, value FROM moz_cookies" ascii wide nocase
        $signal_1 = "originAttributes" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_legacy_password_upload : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legacy Chromium login query with DPAPI recovery and network-write capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review query execution and DPAPI context alongside transfer telemetry; approved forensic and migration tools can share these observations. Matching import and query strings do not prove credential theft."
    strings:
        $signal_0 = "SELECT signon_realm, password_value FROM logins" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_card_unmask_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates unmasked server-card schema fields with network submission capability."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Confirm payment-data ownership, application provenance, and destinations; legitimate wallet and browser synchronization code can contain these fields. Co-occurrence does not prove financial-data recovery or transfer."
    strings:
        $signal_0 = "unmasked_credit_cards" ascii wide nocase
        $signal_1 = "card_number_encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-thirteen correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_v20_appbound_cookie_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium v20 cookie storage with app-bound key handling and outbound request writes."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify profile ownership, process signer, user authorization, and destination; browser migration and security tools may inspect cookie metadata. Static strings do not prove decryption or export."
    strings:
        $signal_0 = "Network/Cookies v20" ascii wide nocase
        $signal_1 = "app_bound_encrypted_key" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_webdata_payment_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium payment record access with encrypted card fields and an HTTP body write."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Review database queries, user consent, signer, and network destination; approved profile migration can access payment metadata. Synthetic fixtures contain no real financial values."
    strings:
        $signal_0 = "Web Data/credit_cards" ascii wide nocase
        $signal_1 = "card_number_encrypted" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_password_store_key_recovery : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium password storage with profile key recovery and a decryption API."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm the profile owner and approved migration or recovery workflow; browser support utilities may use these APIs. Co-occurrence does not establish successful decryption or secret access."
    strings:
        $signal_0 = "Login Data/passwords" ascii wide nocase
        $signal_1 = "os_crypt.encrypted_key" ascii wide nocase
        $signal_2 = "CryptUnprotectData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_leveldb_refresh_token_upload : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium sync refresh-token records with LevelDB state and network request output."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Validate profile scope, token handling approval, signer, and destination; synchronization components store refresh state. The rule does not parse databases or prove a usable token was sent."
    strings:
        $signal_0 = "Sync Data/LevelDB" ascii wide nocase
        $signal_1 = "gaia_id refresh_token" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_nss_base64_login_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS login decoding with encrypted username fields and outbound request writes."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Check profile ownership, NSS call flow, user authorization, and egress destination; migration tools may decode login records. Static observations do not prove password recovery or transmission."
    strings:
        $signal_0 = "NSSBase64_DecodeBuffer" ascii wide nocase
        $signal_1 = "encryptedUsername" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_cookie_db_session_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko cookie database collection with session fields and an outbound request write."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review profile access, process identity, user consent, and destination; privacy and sync tools may read cookie metadata. The match does not show session replay or exfiltration."
    strings:
        $signal_0 = "cookies.sqlite moz_cookies" ascii wide nocase
        $signal_1 = "moz_cookies originAttributes" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_edge_wallet_localstate_key_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Edge payment storage with encrypted card fields and an outbound transfer API."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify user action, profile scope, signer, and network endpoint; approved payment migration may inspect these records. No payment data is included and this rule does not prove extraction."
    strings:
        $signal_0 = "Microsoft/Edge/User Data/Payment Data" ascii wide nocase
        $signal_1 = "card_number_encrypted" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_brave_extension_partitioned_cookie_upload : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Brave extension cookie storage with partition keys and HTTP request output."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check extension provenance, profile ownership, approval, and destination; browser backup software may inspect extension stores. Static strings do not establish cookie recovery or replay."
    strings:
        $signal_0 = "BraveSoftware/Brave-Browser/Default/Extension Cookies" ascii wide nocase
        $signal_1 = "top_frame_site_key" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_opera_login_data_dpapi_access : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Opera login records with password fields and Windows protected-data recovery."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Validate the user-approved migration, profile path, process signer, and destination; password managers may access these fields. The indicator does not prove recovered credentials were exported."
    strings:
        $signal_0 = "Opera Software/Opera Stable/Login Data" ascii wide nocase
        $signal_1 = "password_value" ascii wide nocase
        $signal_2 = "CryptUnprotectData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_vivaldi_extension_login_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Vivaldi extension credential storage with password fields and HTTP body writes."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review extension identity, profile scope, consent, and destination; legitimate browser profile exports may inspect extension state. Static co-occurrence does not demonstrate secret recovery."
    strings:
        $signal_0 = "Vivaldi/User Data/Default/Extension State" ascii wide nocase
        $signal_1 = "encryptedPassword" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_autofill_profile_upload : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium autofill profile records with encrypted values and outbound request output."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Confirm the data migration purpose, profile owner, signer, and destination; browser synchronization may process autofill records. Fixtures contain only inert markers, and matching does not prove data transfer."
    strings:
        $signal_0 = "Web Data/autofill_profiles" ascii wide nocase
        $signal_1 = "value_encrypted" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-fifteen correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_password_value_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Chromium password-only query, CNG decryption, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the password query and recovered GCM plaintext, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "SELECT password_value FROM logins" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_appbound_cookie_length_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted-cookie selection, an app-bound key field, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify the cookie query and the application-bound key recovery path, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "SELECT encrypted_value FROM cookies WHERE length(encrypted_value) > 31" ascii wide nocase
        $signal_1 = "app_bound_encrypted_key" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_partitioned_cookie_gcm_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates partitioned-cookie selection, CNG decryption, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify the partition-key query and decrypted cookie destination, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "SELECT host_key, encrypted_value, top_frame_site_key FROM cookies" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_account_password_notes_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an account-scoped login store, password notes, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the account login-store access and password-note handling, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "Login Data For Account" ascii wide nocase
        $signal_1 = "password_notes" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_nss_bestslot_login_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS slot discovery, login-secret decryption, and HTTP submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the NSS slot and secret-decryption call chain, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "PK11_GetBestSlot" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_nss_private_columns_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS private-key columns, secret decryption, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the NSS private-column query and derived key use, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "SELECT a11, a102 FROM nssPrivate" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_legacy_mozlogins_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legacy Gecko login query, NSS decryption, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the legacy Gecko login-query result and decryptor inputs, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "SELECT hostname, encryptedUsername, encryptedPassword FROM moz_logins" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_pkcs11_certificate_key_export : infostealers windows attack_t1552_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates certificate-key lookup, encrypted private-key export, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1552.004"
        false_positive_guardrail = "Verify the NSS client-certificate ownership and private-key export authorization, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "PK11_FindKeyByAnyCert" ascii wide nocase
        $signal_1 = "PK11_ExportEncryptedPrivKeyInfo" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_firefox_sync_keybundle_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Firefox account state, a synchronization key field, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the Firefox account-state access and synchronization-key destination, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "signedInUser.json" ascii wide nocase
        $signal_1 = "kSync" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_login_journal_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Chromium login rollback journal, password fields, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the rollback-journal collection and recovered credential records, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "Login Data-journal" ascii wide nocase
        $signal_1 = "password_value" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_edge_account_webdata_token_export : infostealers windows attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an Edge account web-data path, encrypted refresh tokens, and network writes."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1528"
        false_positive_guardrail = "Verify the Edge account-store path and refresh-token handling, the PE signer, user authorization, and upload destinations; approved browser migration and forensic tools can contain these APIs. Byte co-occurrence does not prove credential recovery or data flow."
    strings:
        $signal_0 = "Microsoft\\Edge\\User Data\\Default\\Account Web Data" ascii wide nocase
        $signal_1 = "refresh_token_encrypted" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-seventeen correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_realm_username_dpapi_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a realm/username/password query, DPAPI recovery, and HTTP submission in a PE."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review the login-query source, DPAPI inputs, PE signer, and submission destination; approved browser migration and forensic tools can contain these APIs. Visible co-occurrence does not prove credential decryption, linkage to a network request, or unauthorized collection."
    strings:
        $signal_0 = "SELECT signon_realm, username_value, password_value FROM logins" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_unblocked_login_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an unblocked-login password query, CNG decryption, and WinHTTP submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect the selected login rows, CNG key provenance, signer, and upload destination; authorized migration or testing tools may match. Strings and PE headers do not establish that recovered passwords flow into a network request or imply malicious intent."
    strings:
        $signal_0 = "SELECT origin_url, password_value FROM logins WHERE blacklisted_by_user=0" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cookie_source_scheme_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates source-scheme cookie selection, CNG decryption, and WinHTTP writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify the cookie-query owner, decryption inputs, PE signer, and actual network destinations; browser backup or forensic utilities can contain these observations. Co-occurrence does not prove cookie recovery, exfiltration, or unauthorized session reuse."
    strings:
        $signal_0 = "SELECT name, encrypted_value, source_scheme FROM cookies" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_httponly_cookie_dpapi_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HTTP-only cookie selection, DPAPI recovery, and HTTP submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Inspect cookie-store access, DPAPI inputs, signer, and recipient telemetry; approved migration tools may include these APIs and SQL. Raw co-occurrence does not establish successful cookie decryption, request data flow, or malicious session collection."
    strings:
        $signal_0 = "SELECT encrypted_value, is_httponly FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_login_wal_dpapi_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Chromium login write-ahead log, DPAPI recovery, and WinHTTP writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review ownership of the login WAL, DPAPI call inputs, PE signer, and destination; authorized database recovery and browser migration tools can match. A filename and APIs do not prove that credential records are present, decrypted, or sent remotely."
    strings:
        $signal_0 = "Login Data-wal" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cookie_wal_appbound_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cookie write-ahead log, an application-bound key field, and HTTP submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check the cookie WAL contents, application-bound key usage, signer, and HTTP recipient; approved recovery utilities can reference these artifacts. Matching bytes do not prove key recovery, cookie exfiltration, or a bypass of browser protection."
    strings:
        $signal_0 = "Cookies-wal" ascii wide nocase
        $signal_1 = "app_bound_encrypted_key" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_reversed_login_columns_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted Gecko login-column selection, NSS secret recovery, and network writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect the legacy Gecko query, NSS key slot, executable signer, and network recipient; authorized profile conversion and forensics can contain these APIs. Co-occurrence does not establish successful login recovery or credential transfer."
    strings:
        $signal_0 = "SELECT encryptedPassword, encryptedUsername FROM moz_logins" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_legacy_key3_secret_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates the legacy NSS key database, secret decryption, and WinHTTP writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the legacy NSS database owner, decryption authorization, PE signer, and upload destination; browser migration and forensic products may match. Database and API names alone do not establish recovered secrets or malicious data flow."
    strings:
        $signal_0 = "key3.db" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_metadata_item2_password_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSS password metadata selection, password checking, and network writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review the NSS metadata-query source, password-check call context, signer, and remote destination; approved recovery software can contain these names. Static matching does not prove a password bypass, secret recovery, or unauthorized upload."
    strings:
        $signal_0 = "SELECT item2 FROM metadata WHERE id = 'password'" ascii wide nocase
        $signal_1 = "PK11_CheckUserPassword" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_firefox_account_session_token_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Firefox account state, a session-token field, and HTTP submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check Firefox account-file ownership, token handling, signer, and recipient telemetry; approved account migration can touch this state. Co-occurring strings do not establish that a valid session token was read or transmitted without authorization."
    strings:
        $signal_0 = "signedInUser.json" ascii wide nocase
        $signal_1 = "sessionToken" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_autofill_name_value_export : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an autofill name/value query, browser Web Data storage, and network writes."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Confirm the autofill-query scope, Web Data ownership, PE signer, and upload approval; normal browser synchronization and migration can include these observations. Static co-occurrence does not prove personal-data collection or network data flow."
    strings:
        $signal_0 = "SELECT name, value FROM autofill" ascii wide nocase
        $signal_1 = "Web Data" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-nineteen correlated signatures; review the contextual guardrails.

rule vigor_browser_chromium_login_creation_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Chromium login collection including creation dates with decryption and HTTP submission APIs."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify browser profile ownership, decrypted field usage, process signer, and HTTP recipient; approved password migration tools may contain these capabilities. A PE header and API/query strings do not establish collection, data flow, or credential theft."
    strings:
        $signal_0 = "SELECT origin_url, username_value, password_value, date_created FROM logins" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_login_usage_dpapi_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates login secret and usage-count selection with DPAPI and HTTP request submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect the profile path, DPAPI input, request body, and authorized migration workflow; browser recovery tools can include these observations. Static co-occurrence does not show that password values are decrypted or transmitted."
    strings:
        $signal_0 = "SELECT signon_realm, password_value, times_used FROM logins" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cookie_path_gcm_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates cookie host/name/path secret selection with decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review cookie database ownership, session sensitivity, decryption buffers, and recipient; consented browser migration or diagnostics can contain the same APIs. Query and API strings do not establish an extracted session, data flow, or unauthorized use."
    strings:
        $signal_0 = "SELECT host_key, name, path, encrypted_value FROM cookies" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_cookie_expiry_dpapi_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates encrypted cookie values, expiry/security columns, DPAPI, and HTTP submission capability."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Check cookie profile provenance, database schema, decrypted-value handling, and request destination; approved support or migration software may match. Byte co-occurrence does not prove session extraction, successful decryption, or a connected upload path."
    strings:
        $signal_0 = "SELECT encrypted_value, expires_utc, is_secure FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_note_value_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates browser password-note value selection with decryption and HTTP submission APIs."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect the password-note database schema, profile owner, decryption input, and HTTP recipient; consented password-management integrations can contain these strings. Static observations do not establish that notes contain secrets or are decrypted and exported."
    strings:
        $signal_0 = "SELECT value, date_created FROM password_notes" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_card_expiry_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates stored cardholder, expiry, and encrypted card-number selection with decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Confirm the payment database owner, collection scope, process signer, and recipient; authorized browser migration can read payment metadata. Query and API strings do not establish decryption success, transmitted card data, or malicious intent."
    strings:
        $signal_0 = "SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted FROM credit_cards" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_chromium_iban_guid_gcm_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates local IBAN identifiers and protected values with decryption and network writes."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Review the browser payment-store schema, user authorization, decrypted buffers, and write destination; approved payment-data migration tools can match. Raw byte co-occurrence does not establish usable account data, a connected export, or credential theft."
    strings:
        $signal_0 = "SELECT guid, value_encrypted FROM local_ibans" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_login_id_nss_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates legacy Gecko login identifiers and protected credentials with NSS decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Inspect the legacy profile schema, NSS slot authorization, decoded credential handling, and HTTP destination; approved profile recovery may include these observations. Strings alone do not show successful decryption, credential transfer, or unauthorized collection."
    strings:
        $signal_0 = "SELECT id, encryptedUsername, encryptedPassword FROM moz_logins" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_formhistory_field_export : infostealers windows attack_t1005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko form-history field/value selection with its database and HTTP submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1005"
        false_positive_guardrail = "Check the form-history profile owner, selected values, collection purpose, and submission recipient; authorized backup or support software can read these fields. Byte co-occurrence does not prove sensitive data, network transfer, or malicious intent."
    strings:
        $signal_0 = "SELECT fieldname, value FROM moz_formhistory" ascii wide nocase
        $signal_1 = "formhistory.sqlite" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_origin_cookie_http_export : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates origin-scoped Gecko cookie selection with its database and HTTP submission API."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Review cookie origin boundaries, profile consent, HTTP body construction, and destination; approved cookie migration and diagnostics may contain these observations. Static matching does not establish an authenticated session, connected data flow, or session hijacking."
    strings:
        $signal_0 = "SELECT originAttributes, host, name, value FROM moz_cookies" ascii wide nocase
        $signal_1 = "cookies.sqlite" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_json_login_nss_http_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Gecko JSON login-store access with NSS secret decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify profile ownership, user consent, NSS input/output buffers, and the HTTP recipient; authorized password import/export tools may use this combination. A valid PE anchor and matching strings do not establish that decrypted login data reaches the network."
    strings:
        $signal_0 = "logins.json" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-one correlated signatures; review the contextual guardrails.

rule vigor_browser_login_secret_blob_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a saved-login query with CNG decryption and HTTP body writing."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT origin_url, username_value, password_value FROM logins" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_cookie_session_bundle : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cookie value and expiry query with CNG decryption and HTTP body writing."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT host_key, name, encrypted_value, expires_utc FROM cookies" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_login_recovery_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legacy Gecko login query with NSS decryption and Internet transfer APIs."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT hostname, encryptedUsername, encryptedPassword FROM moz_logins" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_form_history_payment_sweep : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Gecko form-history query with its database filename and HTTP body writing."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT value, fieldname FROM moz_formhistory" ascii wide nocase
        $signal_1 = "formhistory.sqlite" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_card_autofill_profile_dump : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an encrypted payment-card query with CNG decryption and Internet transfer APIs."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT name_on_card, card_number_encrypted FROM credit_cards" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_password_note_attachment_scan : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a password-note query with CNG decryption and HTTP body writing."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT parent_id, key, value FROM password_notes" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_cookie_expiry_refresh_capture : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a persistent-cookie query with DPAPI decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT host_key, path, expires_utc, encrypted_value FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_origin_login_usage_audit : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates saved-login usage enumeration with the login database and Internet transfer APIs."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT origin_url, times_used, date_created FROM logins" ascii wide nocase
        $signal_1 = "Login Data" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_iban_autofill_record_collection : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an encrypted IBAN query with DPAPI decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT value_encrypted, guid FROM local_ibans" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "HttpSendRequestA" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_password_store_origin_join : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a saved-login and usage-statistics join with CNG decryption and HTTP submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT l.origin_url, l.username_value, l.password_value FROM logins AS l JOIN stats AS s ON l.origin_url = s.origin_domain" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_cookie_domain_scope_export : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a secure-cookie domain query with DPAPI decryption and Internet transfer APIs."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify the signed caller, approved profile access, user consent, and transfer destination. Migration, recovery, synchronization, and security tools may contain these APIs; static co-occurrence does not establish credential theft, execution, or data flow."
    strings:
        $signal_0 = "SELECT host_key, is_secure, encrypted_value FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-three correlated signatures; review the contextual guardrails.

rule vigor_browser_login_lastused_gcm_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for last-used login records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for last-used login records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT origin_url, username_value, password_value, date_last_used FROM logins" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_login_blocklist_dpapi_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for login records and exclusion flags with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for login records and exclusion flags. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT signon_realm, username_value, password_value, blacklisted_by_user FROM logins" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "HttpSendRequestW" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_cookie_lastaccess_gcm_transfer : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for last-access cookie records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for last-access cookie records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT host_key, name, encrypted_value, last_access_utc FROM cookies" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_cookie_httponly_dpapi_transfer : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for HTTP-only cookie records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for HTTP-only cookie records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT host_key, name, encrypted_value, is_httponly FROM cookies" ascii wide nocase
        $signal_1 = "CryptUnprotectData" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_login_active_gcm_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for non-excluded login records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for non-excluded login records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT origin_url, username_value, password_value FROM logins WHERE blacklisted_by_user = 0" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_password_note_parent_gcm_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for parent-linked password notes with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for parent-linked password notes. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT parent_id, value, date_created FROM password_notes" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_card_usage_gcm_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for payment card records and usage counts with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for payment card records and usage counts. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT name_on_card, card_number_encrypted, use_count FROM credit_cards" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_iban_nickname_gcm_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for named local IBAN records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for named local IBAN records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT guid, nickname, value_encrypted FROM local_ibans" ascii wide nocase
        $signal_1 = "BCryptDecrypt" ascii wide nocase
        $signal_2 = "WinHttpSendRequest" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_realm_nss_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for legacy Gecko realm-scoped login records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for legacy Gecko realm-scoped login records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT hostname, httpRealm, encryptedUsername, encryptedPassword FROM moz_logins" ascii wide nocase
        $signal_1 = "PK11SDR_Decrypt" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_httponly_cookie_transfer : infostealers windows attack_t1539 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for Gecko HTTP-only cookie records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1539"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for Gecko HTTP-only cookie records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT host, name, value, isHttpOnly FROM moz_cookies" ascii wide nocase
        $signal_1 = "cookies.sqlite" ascii wide nocase
        $signal_2 = "WinHttpWriteData" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_browser_gecko_form_usage_transfer : infostealers windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a query for Gecko form-history usage records with store access or decryption and an HTTP transfer API."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "infostealers"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Verify consent, profile provenance, decryption use, and the transfer destination for Gecko form-history usage records. Migration, backup and synchronization tools can share these APIs. A visible query and imports do not prove that recovered values flow to a network request."
    strings:
        $signal_0 = "SELECT fieldname, value, timesUsed FROM moz_formhistory" ascii wide nocase
        $signal_1 = "formhistory.sqlite" ascii wide nocase
        $signal_2 = "InternetWriteFile" ascii wide nocase
        $mz = { 4D 5A }
        $pe = { 50 45 00 00 }
    condition:
        $mz at 0 and $pe at uint32(0x3c) and $signal_0 and $signal_1 and $signal_2
}
