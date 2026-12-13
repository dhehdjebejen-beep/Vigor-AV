// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_lsass_minidump_api_pair : credential_access windows attack_t1003_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects LSASS targeting combined with process dump creation APIs."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.001"
        false_positive_guardrail = "Approved EDR, crash-dump, or diagnostic tools may inspect LSASS; verify signer and dump destination."
    strings:
        $signal_a = "lsass.exe" ascii nocase
        $signal_b = "MiniDumpWriteDump" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_comsvcs_lsass_dump : credential_access windows attack_t1003_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects the COMSVCS MiniDump export paired with an LSASS reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.001"
        false_positive_guardrail = "System diagnostics can create process dumps; confirm an authorized support workflow."
    strings:
        $signal_a = "comsvcs.dll" ascii nocase
        $signal_b = "lsass" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_sam_system_hive_export : credential_access windows attack_t1003_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects registry export requests targeting both SAM and SYSTEM hives."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.002"
        false_positive_guardrail = "Forensic acquisition software may export these hives; verify case or incident authorization."
    strings:
        $signal_a = "reg save hklm\\sam" ascii nocase
        $signal_b = "reg save hklm\\system" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ntds_shadow_copy_access : credential_access windows attack_t1003_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects directory database access paired with shadow-copy tooling."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.003"
        false_positive_guardrail = "Domain backup and recovery processes access these resources; check backup job identity and schedule."
    strings:
        $signal_a = "ntds.dit" ascii nocase
        $signal_b = "vssadmin" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_dcsync_directory_replication : credential_access windows attack_t1003_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects directory replication credential requests using DCSync terminology."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.006"
        false_positive_guardrail = "Directory replication diagnostics may contain these API names; confirm expected DC-to-DC traffic."
    strings:
        $signal_a = "DsGetNCChanges" ascii nocase
        $signal_b = "DRSGetNCChanges" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mimikatz_logon_secret_command : credential_access windows attack_t1003_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a known credential-inspection command paired with its module prompt."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.001"
        false_positive_guardrail = "Authorized red-team or detection tests may include these strings; validate the test window."
    strings:
        $signal_a = "sekurlsa::logonpasswords" ascii nocase
        $signal_b = "mimikatz" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_browser_login_database_collection : credential_access windows attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects browser credential database and profile key references together."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Browser backup or migration utilities may access both files; validate the process signer and user action."
    strings:
        $signal_a = "Login Data" ascii nocase
        $signal_b = "Local State" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_credential_manager_enumeration : credential_access windows attack_t1555_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Credential Manager enumeration with vault item retrieval."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555.004"
        false_positive_guardrail = "Password managers and support utilities may enumerate vault entries; confirm product identity."
    strings:
        $signal_a = "VaultEnumerateItems" ascii nocase
        $signal_b = "VaultGetItem" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_dpapi_masterkey_collection : credential_access windows attack_t1555 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects DPAPI master-key path enumeration paired with decryption API usage."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555"
        false_positive_guardrail = "Profile migration and backup tools can decrypt DPAPI data; validate user consent and destination."
    strings:
        $signal_a = "Protect\\S-1-5-21" ascii nocase
        $signal_b = "CryptUnprotectData" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ssh_private_key_search : credential_access cross_platform attack_t1552_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects private-key collection terminology paired with common SSH profile paths."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.004"
        false_positive_guardrail = "SSH clients, backup tools, and code scanners access keys; verify access purpose and scope."
    strings:
        $signal_a = "id_rsa" ascii nocase
        $signal_b = ".ssh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_keychain_secret_export : credential_access macos attack_t1555_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects macOS keychain export terminology paired with a keychain database path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555.001"
        false_positive_guardrail = "Keychain migration and backup utilities may export keychains; verify the interactive user request."
    strings:
        $signal_a = "security export" ascii nocase
        $signal_b = "login.keychain-db" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_shadow_hash_read : credential_access linux attack_t1003_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects password hash file access paired with shadow-file enumeration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1003.008"
        false_positive_guardrail = "Account management and auditing tools may read shadow data; check privileges and approved use."
    strings:
        $signal_a = "/etc/shadow" ascii nocase
        $signal_b = "getspnam" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_procdump_lsass_full_dump : credential_access windows attack_t1003_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ProcDump full-memory capture with LSASS targeting."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.001"
        false_positive_guardrail = "Incident response can capture LSASS; verify case approval and protected storage."
    strings:
        $signal_a = "procdump -ma" ascii nocase
        $signal_b = "lsass" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ntdsutil_ifm_export : credential_access windows attack_t1003_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs NTDSUtil installation media generation with full export."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.003"
        false_positive_guardrail = "Domain controller provisioning uses IFM; verify operator and export destination."
    strings:
        $signal_a = "ntdsutil" ascii nocase
        $signal_b = "create full" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_lsa_secrets_dump_command : credential_access windows attack_t1003_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs LSA secret dumping with its tooling namespace."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "credential_access"
        mitre_attack = "T1003.004"
        false_positive_guardrail = "Authorized forensics may inspect secrets; confirm case scope and operator."
    strings:
        $signal_a = "lsadump::secrets" ascii nocase
        $signal_b = "privilege::debug" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kerberoast_ticket_export : credential_access windows attack_t1558_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Kerberoast requests with ticket export options."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1558.003"
        false_positive_guardrail = "Identity security assessments may export tickets; verify test authorization."
    strings:
        $signal_a = "kerberoast" ascii nocase
        $signal_b = "/outfile:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_asrep_roast_format : credential_access windows attack_t1558_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs AS-REP roasting with hash output selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1558.004"
        false_positive_guardrail = "Directory audits may test preauthentication; validate assessment scope."
    strings:
        $signal_a = "asreproast" ascii nocase
        $signal_b = "/format:hashcat" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_firefox_login_key_database : credential_access cross_platform attack_t1555_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Firefox login records with the profile key database."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555.003"
        false_positive_guardrail = "Profile backup and migration access both files; verify user consent and destination."
    strings:
        $signal_a = "logins.json" ascii nocase
        $signal_b = "key4.db" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cloud_credentials_profile : credential_access cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an AWS credential file path with its secret field name."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Cloud SDK configuration uses these fields; inspect collection and destination."
    strings:
        $signal_a = ".aws/credentials" ascii nocase
        $signal_b = "aws_secret_access_key" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ssh_ed25519_key_collection : credential_access cross_platform attack_t1552_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an SSH private key filename with key-file content markers."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.004"
        false_positive_guardrail = "SSH clients and backups handle keys; verify access intent and user approval."
    strings:
        $signal_a = "id_ed25519" ascii nocase
        $signal_b = "BEGIN OPENSSH PRIVATE KEY" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cmdkey_saved_credentials : credential_access windows attack_t1555_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs CMDKey enumeration with saved credential targeting."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "credential_access"
        mitre_attack = "T1555.004"
        false_positive_guardrail = "Remote Desktop support may list credentials; inspect subsequent access."
    strings:
        $signal_a = "cmdkey /list" ascii nocase
        $signal_b = "TERMSRV/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_keychain_generic_password : credential_access macos attack_t1555_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs macOS generic password retrieval with plaintext output selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1555.001"
        false_positive_guardrail = "Password managers and automation may request secrets; verify caller and item scope."
    strings:
        $signal_a = "find-generic-password" ascii nocase
        $signal_b = "-w -s" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_service_account_token_mount : credential_access linux attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Kubernetes service-account token path with automatic token mounting."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Pod manifests and cluster diagnostics reference this token path; verify namespace and workload ownership."
    strings:
        $signal_a = "/var/run/secrets/kubernetes.io/serviceaccount" ascii nocase
        $signal_b = "automountServiceAccountToken" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubernetes_secret_yaml_export : credential_access cross_platform attack_t1552_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Kubernetes secret export with explicit Base64 decoding."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.007"
        false_positive_guardrail = "Cluster backups may export secrets; verify access authorization and storage protections."
    strings:
        $signal_a = "kubectl get secrets -o yaml" ascii nocase
        $signal_b = "base64 -d" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_docker_socket_privileged_access : credential_access linux attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Docker socket access with privileged container execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Container management systems use the socket; verify the caller and requested isolation."
    strings:
        $signal_a = "/var/run/docker.sock" ascii nocase
        $signal_b = "--privileged" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_imds_role_credential_read : credential_access cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an instance metadata credential path with role key retrieval."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Cloud agents query instance roles; verify workload identity and least-privilege access."
    strings:
        $signal_a = "/latest/meta-data/iam/security-credentials" ascii nocase
        $signal_b = "AccessKeyId" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_azure_managed_identity_token_request : credential_access windows attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Azure managed identity token retrieval with its metadata header."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Azure SDKs request managed tokens normally; verify the target resource and caller identity."
    strings:
        $signal_a = "metadata/identity/oauth2/token" ascii nocase
        $signal_b = "Metadata: true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_service_account_key_material : credential_access cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a service-account key document with its private-key identifier."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Cloud deployment tooling handles service-account keys; verify secret handling and key rotation."
    strings:
        $signal_a = "\"type\": \"service_account\"" ascii nocase
        $signal_b = "\"private_key_id\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_web_identity_role_token : credential_access cross_platform attack_t1550_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs web-identity role assumption with a federated token file."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1550.001"
        false_positive_guardrail = "Workload identity federation uses these fields normally; verify trust policy, token audience, and caller workload."
    strings:
        $signal_a = "sts:AssumeRoleWithWebIdentity" ascii nocase
        $signal_b = "AWS_WEB_IDENTITY_TOKEN_FILE" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_azure_storage_account_key_query : credential_access cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs storage account key enumeration with structured result selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Storage provisioning may retrieve account keys; verify caller and prefer scoped identity-based access."
    strings:
        $signal_a = "az storage account keys list" ascii nocase
        $signal_b = "--query" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_impersonated_access_token : credential_access cross_platform attack_t1550_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs access-token generation with explicit service-account impersonation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1550.001"
        false_positive_guardrail = "Federated automation may impersonate service accounts; verify delegations, scope, and token destination."
    strings:
        $signal_a = "gcloud auth print-access-token" ascii nocase
        $signal_b = "--impersonate-service-account=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_serviceaccount_key_create : credential_access cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs service-account key creation with an explicit target identity."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Provisioning can create long-lived keys; verify caller authorization, key storage, and rotation policy."
    strings:
        $signal_a = "gcloud iam service-accounts keys create" ascii nocase
        $signal_b = "--iam-account" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_serviceaccount_token_host_mount : credential_access cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a projected service-account token volume with a host filesystem mount."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Workloads use service-account tokens for API access; scope audiences, mount paths, and host privileges."
    strings:
        $signal_a = "serviceAccountToken: { path:" ascii nocase
        $signal_b = "hostPath: /" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_container_metadata_token_exfil_path : credential_access cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs container credential endpoint configuration with an explicit metadata-token file reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "AWS container runtimes expose task credentials to workloads; verify task role scope and endpoint handling."
    strings:
        $signal_a = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" ascii nocase
        $signal_b = "169.254.170.23" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_gcp_metadata_service_account_token_read : credential_access cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Google metadata host with the default service-account access-token route."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "credential_access"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Cloud workloads request metadata tokens routinely; confirm least-privilege service-account scope and caller."
    strings:
        $signal_a = "metadata.google.internal" ascii nocase
        $signal_b = "/computeMetadata/v1/instance/service-accounts/default/token" ascii nocase
    condition:
        $signal_a and $signal_b
}
