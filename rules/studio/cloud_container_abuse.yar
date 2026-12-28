// Iteration-eight correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_metadata_token_exfiltration : cloud_container_abuse cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates instance-metadata token retrieval, workload identity context, and a transfer marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Verify the workload identity, metadata access path, and destination; cloud agents legitimately query instance metadata."
    strings:
        $signal_0 = "169.254.169.254/latest/api/token" ascii wide nocase
        $signal_1 = "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI" ascii wide nocase
        $signal_2 = "forward-cloud-token=aws-task-role" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_imds_token_collection : cloud_container_abuse cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Azure managed-identity metadata access with an explicit token export marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Review the requesting identity and destination; Azure agents use managed-identity endpoints during normal operation."
    strings:
        $signal_0 = "/metadata/identity/oauth2/token" ascii wide nocase
        $signal_1 = "resource=https://vault.azure.net" ascii wide nocase
        $signal_2 = "export-managed-token=azure-workload" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_service_account_token_copy : cloud_container_abuse cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a GCP service-account token endpoint with metadata-flavor and copy markers."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Check metadata request headers, principal, and transfer destination; GCP workloads obtain tokens through metadata."
    strings:
        $signal_0 = "metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=inventory" ascii wide nocase
        $signal_1 = "Metadata-Flavor: Google" ascii wide nocase
        $signal_2 = "copy-workload-token=gcp-instance" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_serviceaccount_secret_stage : cloud_container_abuse cross_platform attack_t1552_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a mounted Kubernetes service-account token with cluster credential staging."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.007"
        false_positive_guardrail = "Verify pod identity, token volume, and data egress; Kubernetes clients routinely read service-account mounts."
    strings:
        $signal_0 = "/var/run/secrets/kubernetes.io/serviceaccount/token" ascii wide nocase
        $signal_1 = "KUBERNETES_SERVICE_HOST" ascii wide nocase
        $signal_2 = "stage-cluster-identity=serviceaccount-copy" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_audit_policy_suppression : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Kubernetes audit-policy exclusion with control-plane log suppression markers."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Confirm the cluster audit policy against approved baselines; test clusters may use reduced logging."
    strings:
        $signal_0 = "audit.k8s.io/v1" ascii wide nocase
        $signal_1 = "omitStages: [RequestReceived]" ascii wide nocase
        $signal_2 = "disable-control-plane-audit=cluster-policy" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_privileged_host_mount : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs privileged pod configuration with host-root mounting and namespace-entry evidence."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review admission controls, pod owner, and image provenance; node-recovery workloads can require host access."
    strings:
        $signal_0 = "securityContext:\\n  privileged: true" ascii wide nocase
        $signal_1 = "mountPath: /host" ascii wide nocase
        $signal_2 = "host namespace access=proc-root" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_socket_container_escape : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Docker socket access with host-root mapping and container-runtime control."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Check who can access the socket and whether the mount is read-only; build and monitoring tools may use Docker APIs."
    strings:
        $signal_0 = "/var/run/docker.sock" ascii wide nocase
        $signal_1 = "bind-source: /" ascii wide nocase
        $signal_2 = "container-runtime-admin=host-control" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_capability_escalation : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs broad Linux capabilities with host namespace access and privileged workload context."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Compare capabilities and namespace settings with deployment policy; diagnostics can request elevated access."
    strings:
        $signal_0 = "capabilities:\\n  add: [SYS_ADMIN]" ascii wide nocase
        $signal_1 = "hostPID: true" ascii wide nocase
        $signal_2 = "namespace-entry=container-host" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_trail_disable_and_export : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates audit-trail shutdown with a cloud identity export marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Validate the change record and continued independent audit collection; maintenance may pause a trail."
    strings:
        $signal_0 = "aws cloudtrail stop-logging" ascii wide nocase
        $signal_1 = "cloudtrail:StopLogging" ascii wide nocase
        $signal_2 = "export-audit-identity=aws-change" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_audit_exemption_and_token : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an audit exemption with service-account credential collection markers."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Review exemption scope and token access separately; policy automation can update audit exemptions."
    strings:
        $signal_0 = "exemptedMembers:" ascii wide nocase
        $signal_1 = "serviceAccount:" ascii wide nocase
        $signal_2 = "collect-identity=cloud-audit-exemption" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_runcommand_secret_stage : cloud_container_abuse cross_platform attack_t1059_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates remote VM command dispatch with managed-identity secret staging."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1059.009"
        false_positive_guardrail = "Verify caller, target VM, script review, and secret destination; remote command execution is an administrative feature."
    strings:
        $signal_0 = "Microsoft.Compute/virtualMachines/runCommand" ascii wide nocase
        $signal_1 = "RunShellScript" ascii wide nocase
        $signal_2 = "stage-managed-secret=vm-job" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_registry_image_credential_theft : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs container-registry credential-file access with image-pull configuration and export evidence."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Check registry scope and destination; deployment tools routinely read Docker configuration and pull secrets."
    strings:
        $signal_0 = "/.docker/config.json" ascii wide nocase
        $signal_1 = "imagePullSecrets:" ascii wide nocase
        $signal_2 = "export-registry-auth=container-job" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-nine correlated signatures; review the contextual guardrails.

rule vigor_cloud_kube_anonymous_cluster_admin : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a compact JSON cluster role binding granting cluster-admin to unauthenticated subjects."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Validate the binding subjects, scope, and admission outcome; isolated training clusters may grant broad roles. This literal compact-JSON indicator does not parse whitespace variants or establish an applied policy."
    strings:
        $signal_0 = "\"kind\":\"ClusterRoleBinding\"" ascii wide nocase
        $signal_1 = "\"name\":\"cluster-admin\"" ascii wide nocase
        $signal_2 = "\"name\":\"system:unauthenticated\"" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_kubelet_anonymous_exec : cloud_container_abuse cross_platform attack_t1609 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates kubelet anonymous access with disabled webhook authorization and a container exec route."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1609"
        false_positive_guardrail = "Check effective kubelet configuration, endpoint exposure, and authorization telemetry; isolated integration tests may disable authentication. Static flags do not show a running endpoint."
    strings:
        $signal_0 = "--anonymous-auth=true" ascii wide nocase
        $signal_1 = "--authorization-mode=AlwaysAllow" ascii wide nocase
        $signal_2 = "/exec/" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_cgroup_release_agent : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates cgroup release-agent configuration, release notification, and a host upper-layer path."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review cgroup version, write privileges, mount isolation, and host execution evidence; container research and diagnostics may quote these paths without a reachable escape."
    strings:
        $signal_0 = "/sys/fs/cgroup" ascii wide nocase
        $signal_1 = "notify_on_release" ascii wide nocase
        $signal_2 = "release_agent" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_core_pattern_pipe : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates host core-pattern writes with process-root paths and a piped interpreter target."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Inspect writable sysctls and host mount boundaries; crash-handler configuration tools may mention these paths. No handler is installed or executed by corpus generation."
    strings:
        $signal_0 = "/proc/sys/kernel/core_pattern" ascii wide nocase
        $signal_1 = "/proc/1/root/" ascii wide nocase
        $signal_2 = "|/bin/sh" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_binfmt_host_interpreter : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates binfmt registration with host process-root paths and ELF interpreter magic."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Confirm mount permissions, interpreter provenance, and registration outcome; emulation infrastructure can configure binfmt legitimately. Byte presence does not establish host execution."
    strings:
        $signal_0 = "/proc/sys/fs/binfmt_misc/register" ascii wide nocase
        $signal_1 = "/proc/1/root/" ascii wide nocase
        $signal_2 = "\\x7fELF" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_ssm_parameter_bulk_decrypt : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates recursive SSM parameter retrieval, decryption, and root-path scope."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Review caller identity, parameter scope, change approval, and output handling; authorized configuration inventory can decrypt parameter trees. No service request is made by this rule."
    strings:
        $signal_0 = "ssm get-parameters-by-path" ascii wide nocase
        $signal_1 = "--with-decryption" ascii wide nocase
        $signal_2 = "--path / --recursive" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_eks_public_endpoint_open : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates EKS cluster configuration changes with public endpoint access and unrestricted IPv4 scope."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Verify the cluster exposure policy, authentication controls, and approved change; test clusters may expose public endpoints. The rule does not parse the effective AWS configuration."
    strings:
        $signal_0 = "eks update-cluster-config" ascii wide nocase
        $signal_1 = "endpointPublicAccess=true" ascii wide nocase
        $signal_2 = "publicAccessCidrs=0.0.0.0/0" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_lambda_layer_credential_hook : cloud_container_abuse cross_platform attack_t1525 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Lambda execution wrapper with runtime credential environment and HTTP submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1525"
        false_positive_guardrail = "Inspect the deployed layer, signer, environment access, and destination; observability layers legitimately wrap Lambda. Static text does not prove credential data enters a request."
    strings:
        $signal_0 = "AWS_LAMBDA_EXEC_WRAPPER" ascii wide nocase
        $signal_1 = "AWS_SESSION_TOKEN" ascii wide nocase
        $signal_2 = "curl --data-binary @" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_vault_rbac_disable : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Key Vault configuration changes with disabled RBAC and an allow-default network policy."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Review effective access policies, firewall exceptions, and change approval; migration workflows can change vault authorization modes. Matching command text does not show a successful policy update."
    strings:
        $signal_0 = "az keyvault update" ascii wide nocase
        $signal_1 = "--enable-rbac-authorization false" ascii wide nocase
        $signal_2 = "--default-action Allow" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_serviceaccount_token_creator : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates service-account policy binding with token-creator privileges for all authenticated users."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Validate the target identity, organization policy, and applied binding; policy scanners and training examples may quote these arguments. Static presence does not establish effective impersonation rights."
    strings:
        $signal_0 = "gcloud iam service-accounts add-iam-policy-binding" ascii wide nocase
        $signal_1 = "roles/iam.serviceAccountTokenCreator" ascii wide nocase
        $signal_2 = "--member=allAuthenticatedUsers" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_validating_webhook_bypass : cloud_container_abuse cross_platform attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates validating webhook configuration with an ignore-on-failure policy and an unreachable loopback endpoint."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Check webhook deployment, endpoint routing, and admission audit records; development fixtures can intentionally fail open. Raw YAML does not establish a cluster-wide enforcement bypass."
    strings:
        $signal_0 = "kind: ValidatingWebhookConfiguration" ascii wide nocase
        $signal_1 = "failurePolicy: Ignore" ascii wide nocase
        $signal_2 = "url: https://127.0.0.1:1/" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-ten correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_s3_public_access_clear : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates S3 policy changes with disabled public-policy and public-bucket restrictions."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Review the target bucket, effective resource policy, and change approval; approved public datasets can relax these controls. Static command text does not show a successful policy change."
    strings:
        $signal_0 = "s3api put-public-access-block" ascii wide nocase
        $signal_1 = "BlockPublicPolicy=false" ascii wide nocase
        $signal_2 = "RestrictPublicBuckets=false" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_snapshot_public_share : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates snapshot permission mutation with creation-volume access granted to all users."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Verify the snapshot owner, sensitivity, effective permissions, and approved publication workflow; test images may be intentionally public. No cloud resource is modified by the rule."
    strings:
        $signal_0 = "ec2 modify-snapshot-attribute" ascii wide nocase
        $signal_1 = "--attribute createVolumePermission" ascii wide nocase
        $signal_2 = "--group-names all" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_ebs_snapshot_public_json : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates snapshot permission updates with JSON public-group additions."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Inspect the full permission delta and resource classification; policy scanners and legitimate publication jobs may contain these arguments. Raw text does not establish actual public exposure."
    strings:
        $signal_0 = "ec2 modify-snapshot-attribute" ascii wide nocase
        $signal_1 = "--create-volume-permission" ascii wide nocase
        $signal_2 = "\"Group\":\"all\"" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_storage_shared_key_enable : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates storage-account mutation with enabled shared-key access and key listing."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Review operator identity, storage policy, key handling, and approved maintenance; migration tooling can enable and enumerate shared keys. Static text does not prove credential extraction."
    strings:
        $signal_0 = "az storage account update" ascii wide nocase
        $signal_1 = "--allow-shared-key-access true" ascii wide nocase
        $signal_2 = "az storage account keys list" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_nsg_any_ssh_ingress : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates NSG rule creation with unrestricted source addresses and SSH destination ports."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Check rule direction, action, priority, attached resources, and approval; isolated lab networks may allow broad SSH ingress. The rule does not evaluate the effective firewall policy."
    strings:
        $signal_0 = "az network nsg rule create" ascii wide nocase
        $signal_1 = "--source-address-prefixes '*'" ascii wide nocase
        $signal_2 = "--destination-port-ranges 22" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_org_policy_disable_audit : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates organization IAM policy updates with exempted principals and data-read audit scope."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Inspect the complete audit configuration and affected principals; approved noise reduction can use exemptions. Co-occurrence does not establish organization-wide loss of audit coverage."
    strings:
        $signal_0 = "gcloud organizations set-iam-policy" ascii wide nocase
        $signal_1 = "exemptedMembers" ascii wide nocase
        $signal_2 = "DATA_READ" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_firewall_public_ssh : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates firewall-rule creation with SSH allowance and unrestricted IPv4 sources."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Verify network, target tags, rule priority, and change approval; isolated lab resources may intentionally allow public SSH. Static flags do not establish successful ingress or compromise."
    strings:
        $signal_0 = "gcloud compute firewall-rules create" ascii wide nocase
        $signal_1 = "--allow=tcp:22" ascii wide nocase
        $signal_2 = "--source-ranges=0.0.0.0/0" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_pod_security_privileged_namespace : cloud_container_abuse cross_platform attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates namespace relabeling with privileged admission enforcement and overwrite semantics."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Check namespace scope, admission exceptions, workload provenance, and authorization; infrastructure namespaces may require privileged policy. Command text does not show an applied or exploitable change."
    strings:
        $signal_0 = "kubectl label namespace" ascii wide nocase
        $signal_1 = "pod-security.kubernetes.io/enforce=privileged" ascii wide nocase
        $signal_2 = "--overwrite" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_node_proxy_clusterrole : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates cluster-role definitions with node-proxy access and unrestricted verbs."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Inspect role bindings, subjects, and effective API permissions; node-management infrastructure can require proxy access. An unbound role alone does not establish an escalation path."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"nodes/proxy\"]" ascii wide nocase
        $signal_2 = "verbs: [\"*\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_containerd_host_root_mount : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates containerd task creation with a host-root bind and recursive writable mount options."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Confirm runtime socket permissions, mount isolation, image provenance, and operator approval; host maintenance can bind the root filesystem. Static text does not prove a container escape."
    strings:
        $signal_0 = "ctr run" ascii wide nocase
        $signal_1 = "type=bind,src=/,dst=/host" ascii wide nocase
        $signal_2 = "options=rbind:rw" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_client_csr_admin_approval : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates client-certificate approval with API client signing and an administrative group subject."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Verify the CSR subject, requester, signer policy, and approval record; controlled cluster bootstrap can approve administrative clients. Raw observations do not establish an issued certificate or effective access."
    strings:
        $signal_0 = "kubectl certificate approve" ascii wide nocase
        $signal_1 = "kubernetes.io/kube-apiserver-client" ascii wide nocase
        $signal_2 = "system:masters" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-eleven correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_org_trail_logging_stop : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates organization-trail discovery with an explicit CloudTrail logging-stop request."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Verify the caller, trail identifier, and approved maintenance window; administrative runbooks may quote these commands. Text observations do not establish a successful logging change or their execution order."
    strings:
        $signal_0 = "cloudtrail describe-trails" ascii wide nocase
        $signal_1 = "IsOrganizationTrail" ascii wide nocase
        $signal_2 = "cloudtrail stop-logging" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_guardduty_detector_disable : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a GuardDuty detector update with its detector selector and explicit disable option."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Check the detector, region, caller, and change record; approved account teardown may disable a detector. Matching command fragments do not show a completed API call or current detector status."
    strings:
        $signal_0 = "guardduty update-detector" ascii wide nocase
        $signal_1 = "--detector-id" ascii wide nocase
        $signal_2 = "--no-enable" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_cloudwatch_loggroup_delete : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates log-group deletion with a CloudTrail log-group target."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Verify retention policy, account ownership, and deletion authorization; lifecycle cleanup may remove obsolete groups. Text co-occurrence does not establish deletion or loss of the underlying audit trail."
    strings:
        $signal_0 = "logs delete-log-group" ascii wide nocase
        $signal_1 = "--log-group-name" ascii wide nocase
        $signal_2 = "/aws/cloudtrail/" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_ecr_public_pull_policy : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an ECR policy update with public principals and image-download permission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Inspect the full policy, conditions, repository scope, and change ticket; intentional public image distribution can match. This raw-byte indicator does not evaluate IAM semantics or establish image transfer."
    strings:
        $signal_0 = "ecr set-repository-policy" ascii wide nocase
        $signal_1 = "\"Principal\":\"*\"" ascii wide nocase
        $signal_2 = "ecr:BatchGetImage" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_vault_public_network_open : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Key Vault update with public networking and an allow-by-default network policy."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Review private-endpoint design, access policy, and approved network change; public vault endpoints may be intentional. Static options do not establish a successful change or anonymous access to secrets."
    strings:
        $signal_0 = "az keyvault update" ascii wide nocase
        $signal_1 = "--public-network-access Enabled" ascii wide nocase
        $signal_2 = "--default-action Allow" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_acr_admin_credential_enable : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates enabling an ACR administrator account with registry credential retrieval."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify registry ownership, deployment requirements, and the requesting identity; approved bootstrap workflows may use administrator credentials. Co-occurrence cannot establish execution order or credential disclosure."
    strings:
        $signal_0 = "az acr update" ascii wide nocase
        $signal_1 = "--admin-enabled true" ascii wide nocase
        $signal_2 = "az acr credential show" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_project_owner_public_binding : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a project IAM update with owner privileges and an all-authenticated-users member."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Inspect the complete IAM request, organization constraints, and caller authorization; security exercises may quote this request. A text match does not establish that the platform accepted a public owner binding."
    strings:
        $signal_0 = "gcloud projects add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--role=roles/owner" ascii wide nocase
        $signal_2 = "--member=allAuthenticatedUsers" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_storage_public_reader : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a storage IAM update with an all-users object-reader grant."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Review bucket purpose, public-access prevention, and change authorization; intentional public asset hosting may match. Raw CLI text does not establish accepted permissions or any actual data transfer."
    strings:
        $signal_0 = "gcloud storage buckets add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--member=allUsers" ascii wide nocase
        $signal_2 = "--role=roles/storage.objectViewer" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_targeted_privileged_debug : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates targeted Kubernetes container debugging with a system-administrator profile."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Verify the operator, target container, debug image, and admission policy; authorized troubleshooting may require this profile. Matching arguments do not demonstrate container escape or host modification."
    strings:
        $signal_0 = "kubectl debug" ascii wide nocase
        $signal_1 = "--target=" ascii wide nocase
        $signal_2 = "--profile=sysadmin" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_impersonate_group_admin : cloud_container_abuse cross_platform attack_t1134 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Kubernetes secret retrieval with user impersonation and a privileged group."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1134"
        false_positive_guardrail = "Inspect impersonation RBAC, caller identity, and audit records; approved permission testing may use these options. Text co-occurrence cannot establish accepted impersonation or exposure of secret values."
    strings:
        $signal_0 = "kubectl get secrets" ascii wide nocase
        $signal_1 = "--as=" ascii wide nocase
        $signal_2 = "--as-group=system:masters" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_nsenter_host_mount : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates namespace entry with the host process mount namespace and root reference."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Check container privileges, process namespace visibility, and the support workflow; host administration may intentionally enter namespaces. These options alone do not prove a crossed isolation boundary or execution."
    strings:
        $signal_0 = "nsenter --mount=/proc/1/ns/mnt" ascii wide nocase
        $signal_1 = "--root=/proc/1/root" ascii wide nocase
        $signal_2 = "--wd=/" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-thirteen correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_iam_access_key_create_cli_export : cloud_container_abuse cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates IAM access-key creation with explicit secret output and role credential use."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Verify operator identity, target principal, key destination, and approved rotation workflow; provisioning systems may create credentials. Static command text does not show a successful cloud API call."
    strings:
        $signal_0 = "aws iam create-access-key" ascii wide nocase
        $signal_1 = "SecretAccessKey" ascii wide nocase
        $signal_2 = "aws sts assume-role" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_kms_key_policy_external_principal : cloud_container_abuse cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates KMS policy replacement with an IAM principal descriptor and decryption permission."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Inspect the complete policy, account relationship, and change approval; cross-account key sharing can be legitimate. The signature does not evaluate effective permissions or prove a policy was applied."
    strings:
        $signal_0 = "aws kms put-key-policy" ascii wide nocase
        $signal_1 = "arn:aws:iam::" ascii wide nocase
        $signal_2 = "kms:Decrypt" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_ecs_exec_privileged_host_mount : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates ECS task launch text with privileged settings and a Docker socket reference."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review task definition, cluster, image provenance, and maintenance authorization; host diagnostics may request elevated access. Static configuration does not prove a container escape."
    strings:
        $signal_0 = "aws ecs run-task" ascii wide nocase
        $signal_1 = "privileged: true" ascii wide nocase
        $signal_2 = "/var/run/docker.sock" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_role_assignment_owner_external : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Azure role assignment creation with Owner rights and an explicit principal selector."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Confirm tenant, assignee identity, scope, and approval; subscription bootstrap can assign owners. The rule does not resolve principals or establish that the assignment succeeded."
    strings:
        $signal_0 = "az role assignment create" ascii wide nocase
        $signal_1 = "--role Owner" ascii wide nocase
        $signal_2 = "--assignee-object-id" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_keyvault_secret_value_export : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Key Vault secret retrieval with explicit value selection and plain-text output."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify caller permissions, vault ownership, and the approved export purpose; authorized automation may retrieve secret values. The signature contains no secret material and does not prove a successful query."
    strings:
        $signal_0 = "az keyvault secret show" ascii wide nocase
        $signal_1 = "--query value" ascii wide nocase
        $signal_2 = "--output tsv" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_service_account_key_upload_file : cloud_container_abuse cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates GCP service-account key upload with a public-key file and target account selector."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Review key provenance, service-account privileges, and change approval; managed key rotation can upload public keys. Static arguments do not establish that a key was registered or used."
    strings:
        $signal_0 = "gcloud iam service-accounts keys upload" ascii wide nocase
        $signal_1 = "--key-file" ascii wide nocase
        $signal_2 = "--iam-account" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_gke_privileged_hostpath_pod : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Kubernetes pod manifest with privileged execution and a host path mount."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Inspect admission policy, namespace, node selector, and workload approval; node maintenance may require host access. YAML text alone does not establish that a pod was accepted or escaped isolation."
    strings:
        $signal_0 = "kind: Pod" ascii wide nocase
        $signal_1 = "privileged: true" ascii wide nocase
        $signal_2 = "hostPath: /" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kubernetes_clusterrole_wildcard_secrets : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cluster role with wildcard verbs and access to secret resources."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Review bindings, subjects, namespace scope, and policy approval; cluster operators may define broad roles. A role manifest alone does not show effective access or a privilege change."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"secrets\"]" ascii wide nocase
        $signal_2 = "verbs: [\"*\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kubernetes_serviceaccount_hostnetwork_token : cloud_container_abuse cross_platform attack_t1528 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates explicit service-account token mounting with an assigned workload identity and host networking."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1528"
        false_positive_guardrail = "Check workload identity, API permissions, namespace controls, and approval; service workloads may need API access. Configuration text does not prove that a token was obtained or misused."
    strings:
        $signal_0 = "automountServiceAccountToken: true" ascii wide nocase
        $signal_1 = "serviceAccountName:" ascii wide nocase
        $signal_2 = "hostNetwork: true" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_containerd_privileged_host_namespace : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates container runtime task creation with host PID namespace and privileged options."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Verify runtime access, target host, image provenance, and operator authorization; node troubleshooting can use host namespaces. Static flags do not demonstrate a successful boundary crossing."
    strings:
        $signal_0 = "ctr run --with-ns" ascii wide nocase
        $signal_1 = "pid:/proc/1/ns/pid" ascii wide nocase
        $signal_2 = "--privileged" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_socket_bind_interactive_container : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an interactive container launch with a Docker socket bind and host-root mount."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review the maintenance purpose, image signer, socket permissions, and host path scope; local support tools may use these mounts. Command text does not prove execution or container escape."
    strings:
        $signal_0 = "docker run -it" ascii wide nocase
        $signal_1 = "/var/run/docker.sock:/var/run/docker.sock" ascii wide nocase
        $signal_2 = "/:/host" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-fifteen correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_policy_version_admin_default : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates IAM policy-version creation, default activation, and unrestricted permissions."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Confirm the policy ARN, affected principals, and new default permission scope against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "aws iam create-policy-version" ascii wide nocase
        $signal_1 = "--set-as-default" ascii wide nocase
        $signal_2 = "\"Action\":\"*\",\"Resource\":\"*\"" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_role_trust_public_assumption : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a role trust-policy update with a wildcard AWS principal and role assumption."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Confirm the role trust conditions and unrestricted AWS principal against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "aws iam update-assume-role-policy" ascii wide nocase
        $signal_1 = "\"Principal\":{\"AWS\":\"*\"}" ascii wide nocase
        $signal_2 = "\"Action\":\"sts:AssumeRole\"" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_secret_stdout_network_export : cloud_container_abuse cross_platform attack_t1555_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates secret-value retrieval, plaintext query output, and standard-input network upload."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1555.006"
        false_positive_guardrail = "Confirm the secret identifier, pipe linkage, and upload destination against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "aws secretsmanager get-secret-value" ascii wide nocase
        $signal_1 = "--query SecretString" ascii wide nocase
        $signal_2 = "curl --data-binary @-" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_vm_defender_tier_disable : cloud_container_abuse cross_platform attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a security-pricing change with Virtual Machines and the free tier."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Confirm the subscription scope and approved Defender for Servers coverage against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "az security pricing create" ascii wide nocase
        $signal_1 = "--name VirtualMachines" ascii wide nocase
        $signal_2 = "--tier Free" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_aks_local_admin_credentials : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates local AKS account activation with administrator credential retrieval."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Confirm the AKS local-account policy and administrator kubeconfig requester against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "az aks update" ascii wide nocase
        $signal_1 = "--enable-local-accounts" ascii wide nocase
        $signal_2 = "az aks get-credentials --admin" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_firewall_allowall_no_logging : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates firewall-rule mutation, disabled logging, and unrestricted protocol access."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Confirm the GCP rule targets, source ranges, and logging change against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "gcloud compute firewall-rules update" ascii wide nocase
        $signal_1 = "--no-enable-logging" ascii wide nocase
        $signal_2 = "--allow=all" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_project_ssh_oslogin_disable : cloud_container_abuse cross_platform attack_t1098_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates project metadata changes, OS Login disablement, and SSH-key injection."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.004"
        false_positive_guardrail = "Confirm the project metadata scope and newly authorized SSH key owner against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "gcloud compute project-info add-metadata" ascii wide nocase
        $signal_1 = "--metadata=enable-oslogin=FALSE" ascii wide nocase
        $signal_2 = "ssh-keys=" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_rbac_identity_impersonation : cloud_container_abuse cross_platform attack_t1134_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Kubernetes cluster role with identity resources and impersonation rights."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1134.001"
        false_positive_guardrail = "Confirm the cluster-role bindings and allowed impersonated identities against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"users\",\"groups\",\"serviceaccounts\"]" ascii wide nocase
        $signal_2 = "verbs: [\"impersonate\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_hostpid_sysadmin_namespace : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates host PID exposure, SYS_ADMIN capability, and the host mount namespace."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Confirm the pod admission exception and host mount-namespace access against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "hostPID: true" ascii wide nocase
        $signal_1 = "capabilities: {add: [\"SYS_ADMIN\"]}" ascii wide nocase
        $signal_2 = "/proc/1/ns/mnt" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_unauthenticated_tcp_daemon : cloud_container_abuse cross_platform attack_t1609 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Docker daemon startup, a public TCP listener, and disabled TLS."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1609"
        false_positive_guardrail = "Confirm the daemon network reachability, authentication proxy, and TLS policy against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "dockerd" ascii wide nocase
        $signal_1 = "-H tcp://0.0.0.0:2375" ascii wide nocase
        $signal_2 = "--tls=false" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_nerdctl_unconfined_host_pid : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates nerdctl container execution, disabled seccomp confinement, and host PID sharing."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Confirm the container workload approval and host-process isolation exception against approved changes and effective access policies; administrators and audit records can contain this combination. Review complete arguments and scope because static co-occurrence does not establish execution or abuse."
    strings:
        $signal_0 = "nerdctl run" ascii wide nocase
        $signal_1 = "--security-opt seccomp=unconfined" ascii wide nocase
        $signal_2 = "--pid=host" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-seventeen correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_trail_region_global_reduction : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates CloudTrail mutation with removal of multi-region and global-service event coverage."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Review the trail scope and replacement audit coverage against approved changes; administrators or audit logs can contain this combination. Visible arguments do not prove execution, effective coverage loss, or malicious intent."
    strings:
        $signal_0 = "aws cloudtrail update-trail" ascii wide nocase
        $signal_1 = "--no-is-multi-region-trail" ascii wide nocase
        $signal_2 = "--no-include-global-service-events" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_securityhub_standards_disable : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Security Hub standards disablement with subscription arguments and an AWS Security Hub ARN."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Confirm the affected standards subscriptions, account and region, and replacement monitoring; authorized standards maintenance can match. Static arguments do not prove a successful API call, disabled controls, or unauthorized defense impairment."
    strings:
        $signal_0 = "aws securityhub batch-disable-standards" ascii wide nocase
        $signal_1 = "--standards-subscription-arns" ascii wide nocase
        $signal_2 = "arn:aws:securityhub:" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_bucket_acl_public_write : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates bucket ACL mutation, public read/write access, and explicit bucket targeting."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Review the bucket identity, object-ownership mode, public-access blocks, and approved exposure; administrators and policy tests may quote this command. Co-occurrence does not establish effective public access or a successful policy change."
    strings:
        $signal_0 = "aws s3api put-bucket-acl" ascii wide nocase
        $signal_1 = "--acl public-read-write" ascii wide nocase
        $signal_2 = "--bucket" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_blob_public_default_allow : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Azure storage mutation, public blob permission, and an allow-by-default network policy."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Check storage-account scope, container ACLs, network reachability, and approved changes; legitimate public-content hosting may require these options. Byte co-occurrence does not establish exposed blob data or an effective permission change."
    strings:
        $signal_0 = "az storage account update" ascii wide nocase
        $signal_1 = "--allow-blob-public-access true" ascii wide nocase
        $signal_2 = "--default-action Allow" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_loganalytics_forced_delete : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Log Analytics workspace deletion, forced removal, and suppressed confirmation."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Validate the workspace resource ID, retention requirements, and decommission approval; authorized cleanup or test automation can match. Matching arguments do not prove workspace deletion or loss of security evidence."
    strings:
        $signal_0 = "az monitor log-analytics workspace delete" ascii wide nocase
        $signal_1 = "--force true" ascii wide nocase
        $signal_2 = "--yes" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_serviceaccount_logwriter_remove : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates project IAM binding removal with a log-writer role and service-account principal."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Inspect the service account, inherited roles, alternative log sinks, and approved IAM change; routine service-account retirement may match. Static strings do not establish effective logging loss or successful policy mutation."
    strings:
        $signal_0 = "gcloud projects remove-iam-policy-binding" ascii wide nocase
        $signal_1 = "--role=roles/logging.logWriter" ascii wide nocase
        $signal_2 = "--member=serviceAccount:" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_gke_network_boundaries_disable : cloud_container_abuse cross_platform attack_t1562_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates GKE cluster mutation with disabled network policy and master authorized networks."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.007"
        false_positive_guardrail = "Review cluster mode, control-plane reachability, substitute network controls, and approved changes; isolated test clusters may use these flags. Co-occurring arguments do not establish supported options, execution, or effective public exposure."
    strings:
        $signal_0 = "gcloud container clusters update" ascii wide nocase
        $signal_1 = "--no-enable-network-policy" ascii wide nocase
        $signal_2 = "--no-enable-master-authorized-networks" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_clusterrole_pod_exec_create : cloud_container_abuse cross_platform attack_t1609 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cluster-scoped role with pod-exec resource access and create permission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1609"
        false_positive_guardrail = "Inspect role bindings, allowed subjects, namespace scope, and operational need; approved support roles can grant pod exec. Visible YAML fragments do not establish a valid manifest, effective binding, or unauthorized container execution."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"pods/exec\"]" ascii wide nocase
        $signal_2 = "verbs: [\"create\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_hostipc_privileged_pod : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a pod declaration with host IPC sharing and privileged container context."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review workload provenance, admission exceptions, host IPC access, and required capabilities; approved node agents can require this configuration. Co-occurrence does not establish a deployable pod, a host escape, or malicious intent."
    strings:
        $signal_0 = "kind: Pod" ascii wide nocase
        $signal_1 = "hostIPC: true" ascii wide nocase
        $signal_2 = "privileged: true" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_host_disk_sysadmin : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Docker execution, host block-device exposure, and SYS_ADMIN capability."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Check device mapping permissions, capability policy, image provenance, and maintenance approval; authorized disk recovery containers may match. Static arguments do not prove container execution, a mounted host disk, or a successful escape."
    strings:
        $signal_0 = "docker run" ascii wide nocase
        $signal_1 = "--device=/dev/sda" ascii wide nocase
        $signal_2 = "--cap-add=SYS_ADMIN" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_podman_host_userns_sysadmin : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Podman execution, host user-namespace sharing, and SYS_ADMIN capability."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Verify rootful versus rootless operation, namespace mappings, capability bounds, and workload approval; approved infrastructure tooling may match. Co-occurring flags do not establish host privileges, execution, or a container escape."
    strings:
        $signal_0 = "podman run" ascii wide nocase
        $signal_1 = "--userns=host" ascii wide nocase
        $signal_2 = "--cap-add=SYS_ADMIN" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-nineteen correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_audit_prefix_lifecycle_expiry : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an S3 lifecycle update targeting audit-log prefixes with one-day object expiration."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Inspect the affected bucket, lifecycle rule status, retention policy, and approved change; test accounts or authorized retention management can contain these clauses. Static text does not establish that the rule is enabled, targets production logs, or was applied."
    strings:
        $signal_0 = "aws s3api put-bucket-lifecycle-configuration" ascii wide nocase
        $signal_1 = "\"Prefix\":\"AWSLogs/\"" ascii wide nocase
        $signal_2 = "\"Expiration\":{\"Days\":1}" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_trail_management_events_exclusion : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates CloudTrail event-selector changes with write-only scope and excluded management events."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Review trail coverage, data-event selectors, organization logging, and change authorization; legitimate data-only trails may use these settings. Co-occurring clauses do not establish their object association, successful application, or a gap in other audit controls."
    strings:
        $signal_0 = "aws cloudtrail put-event-selectors" ascii wide nocase
        $signal_1 = "\"ReadWriteType\":\"WriteOnly\"" ascii wide nocase
        $signal_2 = "\"IncludeManagementEvents\":false" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_user_admin_policy_attachment : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates direct IAM user policy attachment with the managed AdministratorAccess policy."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Verify the target user, operator identity, approval, and effective policy boundaries; authorized administrator provisioning can match. Static command fragments do not establish execution, successful attachment, effective privilege, or an unauthorized account change."
    strings:
        $signal_0 = "aws iam attach-user-policy" ascii wide nocase
        $signal_1 = "arn:aws:iam::aws:policy/AdministratorAccess" ascii wide nocase
        $signal_2 = "--user-name" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_sp_far_future_secret_append : cloud_container_abuse cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates service-principal credential reset with append mode and a far-future expiry."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Review the service principal owner, credential policy, expiry constraints, and approved rotation; test scripts or legacy provisioning may include this request. The signature does not prove command execution, accepted lifetime, or successful credential persistence."
    strings:
        $signal_0 = "az ad sp credential reset" ascii wide nocase
        $signal_1 = "--append" ascii wide nocase
        $signal_2 = "--end-date 2099-" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_disk_daylong_read_export : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates managed-disk access grants with read access and a day-long export lifetime."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Check disk ownership, grant recipient, export network restrictions, and the backup or forensic case; approved disk migration may request this lifetime. Text co-occurrence does not establish a granted URL, copied disk, sensitive contents, or unauthorized transfer."
    strings:
        $signal_0 = "az disk grant-access" ascii wide nocase
        $signal_1 = "--access-level Read" ascii wide nocase
        $signal_2 = "--duration-in-seconds 86400" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_organization_default_sink_disable : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates organization-level logging settings changes with default-sink suppression."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Inspect organization inheritance, replacement sinks, log retention, and the approved change; centralized logging deployments may disable the default sink. Static fragments do not establish execution, loss of all audit data, or an unauthorized monitoring change."
    strings:
        $signal_0 = "gcloud logging settings update" ascii wide nocase
        $signal_1 = "--disable-default-sink" ascii wide nocase
        $signal_2 = "--organization=" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_public_serviceaccount_key_admin : cloud_container_abuse cross_platform attack_t1098_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a service-account IAM binding with public membership and key-administration permissions."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.001"
        false_positive_guardrail = "Review the service account, organization constraints, role permissions, and policy-change approval; security tests may quote public binding requests. Byte co-occurrence does not establish an accepted binding, generated key, or successful privilege change."
    strings:
        $signal_0 = "gcloud iam service-accounts add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--role=roles/iam.serviceAccountKeyAdmin" ascii wide nocase
        $signal_2 = "--member=allUsers" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_csr_approval_update_role : cloud_container_abuse cross_platform attack_t1649 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Kubernetes cluster role with certificate-request approval updates."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1649"
        false_positive_guardrail = "Inspect role bindings, signer restrictions, certificate subjects, and approval policy; certificate controllers legitimately hold approval permissions. Text co-occurrence does not establish a bound role, approved certificate, usable identity, or successful account persistence."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"certificatesigningrequests/approval\"]" ascii wide nocase
        $signal_2 = "verbs: [\"update\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_all_serviceaccounts_cluster_admin : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cluster-admin binding with the group containing all Kubernetes service accounts."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Review subject kind, role reference, namespace scope, admission controls, and deployment approval; lab clusters or security tests may contain these observations. Visible YAML strings do not prove shared object membership, an applied binding, or effective privilege."
    strings:
        $signal_0 = "kind: ClusterRoleBinding" ascii wide nocase
        $signal_1 = "name: cluster-admin" ascii wide nocase
        $signal_2 = "name: system:serviceaccounts" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_podman_privileged_host_root_write : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Podman privileged execution with a writable host-root volume."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Inspect rootful versus rootless operation, user namespaces, host path permissions, and maintenance approval; authorized recovery containers may mount the host root. Command fragments do not establish container launch, host privilege, or a successful escape."
    strings:
        $signal_0 = "podman run" ascii wide nocase
        $signal_1 = "--privileged" ascii wide nocase
        $signal_2 = "--volume /:/host:rw" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_raw_host_memory_device : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Docker execution with the host memory device and raw-I/O capability."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Verify kernel memory-device restrictions, container user privileges, hardware diagnostics ownership, and change approval; authorized diagnostics can request these options. Static strings do not establish a launched container, readable host memory, or a successful boundary escape."
    strings:
        $signal_0 = "docker run" ascii wide nocase
        $signal_1 = "--device=/dev/mem" ascii wide nocase
        $signal_2 = "--cap-add=SYS_RAWIO" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-one correlated signatures; review the contextual guardrails.

rule vigor_cloud_kubernetes_audit_stage_suppression : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Kubernetes audit policy configuration with broad stage omission and disabled request recording."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Compare the policy with cluster logging requirements and approved exclusions; test manifests may document audit settings. Confirm the active API server configuration and effective policy before inferring log tampering."
    strings:
        $signal_0 = "apiVersion: audit.k8s.io/v1" ascii wide nocase
        $signal_1 = "omitStages: [RequestReceived, ResponseComplete]" ascii wide nocase
        $signal_2 = "level: Metadata" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_runtime_socket_mount : cloud_container_abuse cross_platform attack_t1610 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a privileged pod with a host runtime socket mount and host namespace access."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1610"
        false_positive_guardrail = "Review workload owner, deployment purpose, and admission controls; node agents may need elevated access. Confirm the running pod and mounted socket permissions before assessing host impact."
    strings:
        $signal_0 = "privileged: true" ascii wide nocase
        $signal_1 = "/var/run/containerd/containerd.sock" ascii wide nocase
        $signal_2 = "hostPID: true" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_service_account_long_lived_federated_token : cloud_container_abuse cross_platform attack_t1552_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a projected service-account token with a year-long lifetime and federation audience."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.007"
        false_positive_guardrail = "Validate the approved workload identity, audience, and effective token lifetime; legitimate federation uses projected tokens. A year-long request merits review but visible configuration does not prove a token was issued or stolen."
    strings:
        $signal_0 = "serviceAccountToken:" ascii wide nocase
        $signal_1 = "expirationSeconds: 31536000" ascii wide nocase
        $signal_2 = "audience: sts.amazonaws.com" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_iam_external_principal_admin_grant : cloud_container_abuse cross_platform attack_t1098_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an external principal with an administrator role and persistent policy binding."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.003"
        false_positive_guardrail = "Verify the principal, change ticket, and approved role scope; deployment records may include policy commands. Confirm the resulting effective binding and account ownership."
    strings:
        $signal_0 = "principalSet://iam.googleapis.com/" ascii wide nocase
        $signal_1 = "roles/owner" ascii wide nocase
        $signal_2 = "gcloud projects add-iam-policy-binding" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_public_legacy_object_reader : cloud_container_abuse cross_platform attack_t1530 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a bucket IAM change with anonymous access through the legacy object-reader role."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1530"
        false_positive_guardrail = "Confirm the bucket is intentionally public and contains no private exports or credentials; public asset hosting can require anonymous readers. A command record does not prove execution, effective policy, or data access."
    strings:
        $signal_0 = "gcloud storage buckets add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--member=allUsers" ascii wide nocase
        $signal_2 = "--role=roles/storage.legacyObjectReader" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_metadata_proxy_forwarding_configuration : cloud_container_abuse cross_platform attack_t1552_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an all-interface HTTP proxy with Google metadata forwarding and its request header."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.005"
        false_positive_guardrail = "Check network reachability, authentication, location restrictions, and the approved workload; controlled proxies may legitimately forward metadata. Visible directives do not prove an externally reachable server or successful credential retrieval."
    strings:
        $signal_0 = "proxy_pass http://metadata.google.internal" ascii wide nocase
        $signal_1 = "proxy_set_header Metadata-Flavor Google" ascii wide nocase
        $signal_2 = "listen 0.0.0.0:" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_host_proc_mount_escape : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a writable host process mount with namespace sharing and a privileged container setting."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Validate the final pod specification and workload purpose; node diagnostics can mount host paths. Check mount propagation, access controls, and runtime state before inferring escape potential."
    strings:
        $signal_0 = "mountPath: /host/proc" ascii wide nocase
        $signal_1 = "hostPID: true" ascii wide nocase
        $signal_2 = "readOnly: false" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_registry_anonymous_push_policy : cloud_container_abuse cross_platform attack_t1525 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an artifact repository policy change with anonymous writer access."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1525"
        false_positive_guardrail = "Review repository ownership, effective organization policy, and change approval before inferring supply-chain abuse. A command record may be documentation or a rejected request and does not prove a successful policy grant or image push."
    strings:
        $signal_0 = "gcloud artifacts repositories add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--member=allUsers" ascii wide nocase
        $signal_2 = "--role=roles/artifactregistry.writer" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_function_environment_secret_dump : cloud_container_abuse cross_platform attack_t1552_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates serverless function configuration retrieval with raw environment-variable JSON output."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.001"
        false_positive_guardrail = "Verify the authorized operator, function scope, terminal logging, and secret-management policy; administrators can inspect environment configuration. Static command fragments do not establish secret presence, execution, or disclosure."
    strings:
        $signal_0 = "aws lambda get-function-configuration" ascii wide nocase
        $signal_1 = "--query Environment.Variables" ascii wide nocase
        $signal_2 = "--output json" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kubelet_anonymous_debugging_handlers : cloud_container_abuse cross_platform attack_t1552_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates anonymous kubelet access with permissive authorization and enabled debugging handlers."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1552.007"
        false_positive_guardrail = "Confirm the effective kubelet configuration, interface binding, firewall rules, and approved test scope; isolated labs may enable debugging handlers. String matches do not establish active flags, remote reachability, or successful command execution."
    strings:
        $signal_0 = "--anonymous-auth=true" ascii wide nocase
        $signal_1 = "--authorization-mode=AlwaysAllow" ascii wide nocase
        $signal_2 = "--enable-debugging-handlers=true" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_container_capability_and_host_device_access : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates all-capability container configuration with host physical-memory access and privileged mode."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Validate the approved diagnostic workload, admission policy, and actual host device mount; hardware tooling may require unusual privileges. Co-occurring YAML observations do not prove scheduling, a successful mount, or container escape."
    strings:
        $signal_0 = "add: [\"ALL\"]" ascii wide nocase
        $signal_1 = "/dev/mem" ascii wide nocase
        $signal_2 = "privileged: true" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-three correlated signatures; review the contextual guardrails.

rule vigor_cloud_aws_rds_snapshot_public_restore : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates public restoration access on an RDS snapshot."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Review the snapshot owner, sharing scope and approved account list. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "aws rds modify-db-snapshot-attribute" ascii wide nocase
        $signal_1 = "--attribute-name restore" ascii wide nocase
        $signal_2 = "--values-to-add all" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_kms_minimum_deletion_window : cloud_container_abuse cross_platform attack_t1485 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates the minimum KMS key deletion waiting period."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1485"
        false_positive_guardrail = "Review the key usage, recovery plan and authorized retirement ticket. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "aws kms schedule-key-deletion" ascii wide nocase
        $signal_1 = "--pending-window-in-days 7" ascii wide nocase
        $signal_2 = "--key-id" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_aws_cloudtrail_insights_clear : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates empty CloudTrail Insights selectors."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Review the trail ownership and whether insight removal is approved. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "aws cloudtrail put-insight-selectors" ascii wide nocase
        $signal_1 = "--insight-selectors []" ascii wide nocase
        $signal_2 = "--trail-name" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_vault_serviceprincipal_secret_read : cloud_container_abuse cross_platform attack_t1098 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates service-principal permission to enumerate and read vault secrets."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098"
        false_positive_guardrail = "Review the principal ownership, vault policy and least-privilege requirement. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "az keyvault set-policy" ascii wide nocase
        $signal_1 = "--secret-permissions get list" ascii wide nocase
        $signal_2 = "--spn" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_azure_snapshot_daylong_read_export : cloud_container_abuse cross_platform attack_t1537 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a day-long Azure snapshot read grant."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1537"
        false_positive_guardrail = "Review the snapshot export ticket, SAS lifetime and recipient. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "az snapshot grant-access" ascii wide nocase
        $signal_1 = "--access-level Read" ascii wide nocase
        $signal_2 = "--duration-in-seconds 86400" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_logging_bucket_short_retention : cloud_container_abuse cross_platform attack_t1562_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates one-day global logging-bucket retention."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1562.008"
        false_positive_guardrail = "Review the bucket retention baseline and audit requirements. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "gcloud logging buckets update" ascii wide nocase
        $signal_1 = "--retention-days=1" ascii wide nocase
        $signal_2 = "--location=global" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_gcp_instance_public_osadmin : cloud_container_abuse cross_platform attack_t1098 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an instance-level public OS Login administrator binding."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098"
        false_positive_guardrail = "Review the instance policy and principal validity; the service may reject unsupported public members. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "gcloud compute instances add-iam-policy-binding" ascii wide nocase
        $signal_1 = "--member=allUsers" ascii wide nocase
        $signal_2 = "--role=roles/compute.osAdminLogin" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_clusterrole_escalate_permission : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates cluster-role privilege escalation permission."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Review the binding subjects and the approved RBAC administration scope. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"clusterroles\"]" ascii wide nocase
        $signal_2 = "verbs: [\"escalate\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_kube_roles_bind_permission : cloud_container_abuse cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates role binding permission across namespaced and cluster roles."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Review the binding subjects, resource names and escalation boundaries. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "kind: ClusterRole" ascii wide nocase
        $signal_1 = "resources: [\"roles\",\"clusterroles\"]" ascii wide nocase
        $signal_2 = "verbs: [\"bind\"]" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_podman_hostpid_label_disable : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Podman host process access with label isolation disabled."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review the debugging approval, namespace ownership and SELinux policy. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "podman create" ascii wide nocase
        $signal_1 = "--pid=host" ascii wide nocase
        $signal_2 = "--security-opt label=disable" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}

rule vigor_cloud_docker_host_cgroup_sysadmin : cloud_container_abuse cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Docker host cgroups with system-administration capability."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "cloud_container_abuse"
        mitre_attack = "T1611"
        false_positive_guardrail = "Review the host cgroup exposure and approved container capabilities. Authorized maintenance and security exercises may use the same options. Static text does not parse command arguments or policy documents, establish execution, or prove that the observations affect the same resource."
    strings:
        $signal_0 = "docker run" ascii wide nocase
        $signal_1 = "--cgroupns=host" ascii wide nocase
        $signal_2 = "--cap-add=SYS_ADMIN" ascii wide nocase
    condition:
        $signal_0 and $signal_1 and $signal_2
}
