// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_shadow_copy_delete_all : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects deletion of all shadow copies with a quiet option."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Backup administrators may prune snapshots; confirm change ticket and maintenance window."
    strings:
        $signal_a = "delete shadows" ascii nocase
        $signal_b = "/all /quiet" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_backup_catalog_deletion : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Windows backup catalog deletion with a quiet flag."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Disaster-recovery maintenance can rebuild a catalog; validate the backup operator and schedule."
    strings:
        $signal_a = "wbadmin delete catalog" ascii nocase
        $signal_b = "-quiet" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_disable_recovery_environment : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects recovery settings being disabled alongside boot recovery changes."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Image customization may set recovery options; verify the deployment baseline and operator."
    strings:
        $signal_a = "recoveryenabled no" ascii nocase
        $signal_b = "bootstatuspolicy ignoreallfailures" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_volume_free_space_wipe : ransomware_indicators windows attack_t1070_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects secure free-space wiping invoked against a volume."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1070.004"
        false_positive_guardrail = "IT sanitization before device reuse can wipe free space; confirm the asset retirement workflow."
    strings:
        $signal_a = "cipher.exe" ascii nocase
        $signal_b = "/w:C:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ransom_note_recovery_demand : ransomware_indicators windows attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects an encryption notice paired with recovery-key instructions."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Security awareness exercises may use simulated notices; validate exercise approval and scope."
    strings:
        $signal_a = "Your files have been encrypted" ascii nocase
        $signal_b = "recovery key" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ransom_note_contact_demand : ransomware_indicators windows attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects an encryption notice paired with an external contact demand."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "A tabletop or simulation artifact may contain this text; verify exercise labeling and location."
    strings:
        $signal_a = "files are encrypted" ascii nocase
        $signal_b = "contact support to decrypt" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mass_extension_rename_script : ransomware_indicators windows attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects bulk file-renaming logic paired with a locked-extension marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Bulk rename and migration scripts may process trees; verify target extension and change request."
    strings:
        $signal_a = "Get-ChildItem -Recurse" ascii nocase
        $signal_b = ".locked" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_file_walk_with_encrypt_api : ransomware_indicators windows attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects recursive file enumeration combined with an encryption API reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Backup, encryption, and endpoint products may use both APIs; inspect the caller and file scope."
    strings:
        $signal_a = "FindFirstFile" ascii nocase
        $signal_b = "CryptEncrypt" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_crypto_key_generation_file_walk : ransomware_indicators windows attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects key generation paired with recursive filesystem traversal."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Legitimate encryption utilities may traverse files; validate the approved product and destination."
    strings:
        $signal_a = "BCryptGenerateSymmetricKey" ascii nocase
        $signal_b = "FindFirstFile" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_backup_service_stop_and_delete : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects backup service disruption paired with snapshot deletion."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Planned backup maintenance may stop VSS; confirm snapshots are retained or intentionally retired."
    strings:
        $signal_a = "Stop-Service VSS" ascii nocase
        $signal_b = "delete shadows" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_snapshot_removal_sequence : ransomware_indicators linux attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Linux snapshot cleanup paired with broad file encryption terminology."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Storage administrators may remove logical volumes; validate host role and approved change."
    strings:
        $signal_a = "lvremove" ascii nocase
        $signal_b = "encrypting files" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_macos_backup_exclusion_and_notice : ransomware_indicators macos attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Time Machine exclusion changes paired with an encryption notice."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Backup troubleshooting may exclude a path; verify the affected path and user-approved reason."
    strings:
        $signal_a = "tmutil addexclusion" ascii nocase
        $signal_b = "files are encrypted" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmic_shadowcopy_delete : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs WMI shadow copy enumeration with quiet deletion."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Backup maintenance may remove snapshots; confirm retention policy and operator."
    strings:
        $signal_a = "wmic shadowcopy" ascii nocase
        $signal_b = "delete /nointeractive" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bcdedit_recovery_disable : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs boot configuration editing with recovery disablement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Image deployment may alter recovery; compare with the approved baseline."
    strings:
        $signal_a = "bcdedit" ascii nocase
        $signal_b = "recoveryenabled no" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wbadmin_systemstate_delete : ransomware_indicators windows attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs system state backup deletion with all-version selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Backup retirement can remove all versions; verify an approved recovery alternative."
    strings:
        $signal_a = "wbadmin delete systemstatebackup" ascii nocase
        $signal_b = "-keepVersions:0" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_backup_service_forced_stop : ransomware_indicators windows attack_t1489 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs backup service selection with forced service stopping."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1489"
        false_positive_guardrail = "Backup upgrades may stop services; verify maintenance timing and restoration."
    strings:
        $signal_a = "Stop-Service" ascii nocase
        $signal_b = "VeeamBackupSvc" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ransom_payment_deadline : ransomware_indicators cross_platform attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a decryption payment demand with a deadline."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Awareness exercises may include ransom text; verify exercise labeling."
    strings:
        $signal_a = "pay for decryption" ascii nocase
        $signal_b = "within 72 hours" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ransom_bitcoin_wallet_demand : ransomware_indicators cross_platform attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an encryption notice with a Bitcoin payment demand."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Simulated incident materials may match; verify document context."
    strings:
        $signal_a = "encrypted all your documents" ascii nocase
        $signal_b = "Bitcoin payment" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ransom_key_server_notice : ransomware_indicators cross_platform attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a decryption notice with a personal recovery identifier."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Recovery software or exercises may use these terms; verify origin and purpose."
    strings:
        $signal_a = "decryption server" ascii nocase
        $signal_b = "personal recovery ID" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_zfs_snapshot_destroy : ransomware_indicators linux attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs recursive ZFS destruction with snapshot targeting."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Storage maintenance may prune snapshots; validate exact dataset and retention."
    strings:
        $signal_a = "zfs destroy -r" ascii nocase
        $signal_b = "@snapshot" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_btrfs_snapshot_delete : ransomware_indicators linux attack_t1490 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Btrfs subvolume deletion with snapshot directory targeting."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1490"
        false_positive_guardrail = "Snapshot rotation is legitimate; verify policy and available recovery points."
    strings:
        $signal_a = "btrfs subvolume delete" ascii nocase
        $signal_b = "/.snapshots/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_recursive_aes_file_encrypt : ransomware_indicators cross_platform attack_t1486 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs recursive file traversal with AES encryption context creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "ransomware_indicators"
        mitre_attack = "T1486"
        false_positive_guardrail = "Backup encryption can traverse trees; verify destination and approved product."
    strings:
        $signal_a = "os.walk(" ascii nocase
        $signal_b = "AES.new(" ascii nocase
    condition:
        $signal_a and $signal_b
}
