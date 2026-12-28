// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_windows_run_key_command : persistence cross_platform attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a Run key write paired with a registry command invocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Software installers commonly create Run entries; validate the target path and signed product."
    strings:
        $signal_a = "\\CurrentVersion\\Run" ascii nocase
        $signal_b = "reg add" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_scheduled_task_logon_trigger : persistence cross_platform attack_t1053_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a scheduled task created with a logon trigger."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1053.005"
        false_positive_guardrail = "Per-user update agents may schedule logon tasks; confirm task author and executable signer."
    strings:
        $signal_a = "schtasks /create" ascii nocase
        $signal_b = "/sc onlogon" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_service_creation_binary_path : persistence cross_platform attack_t1543_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects service creation with an explicit binary path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1543.003"
        false_positive_guardrail = "Installers and service managers create services; verify the service name and signed binary."
    strings:
        $signal_a = "sc create" ascii nocase
        $signal_b = "binPath=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmi_event_subscription_consumer : persistence cross_platform attack_t1546_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects WMI event subscription classes paired with a command consumer."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.003"
        false_positive_guardrail = "Monitoring and management products can use WMI subscriptions; validate namespace, owner, and command."
    strings:
        $signal_a = "__EventFilter" ascii nocase
        $signal_b = "CommandLineEventConsumer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_startup_folder_script_copy : persistence cross_platform attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects startup folder targeting combined with file copy behavior."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "persistence"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Installers may deploy startup helpers; verify path, signer, and user consent."
    strings:
        $signal_a = "\\Start Menu\\Programs\\Startup" ascii nocase
        $signal_b = "Copy-Item" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_winlogon_userinit_change : persistence cross_platform attack_t1547_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Winlogon Userinit configuration modification."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1547.004"
        false_positive_guardrail = "Shell customization and enterprise imaging may set Userinit; compare against the approved baseline."
    strings:
        $signal_a = "Winlogon" ascii nocase
        $signal_b = "Userinit" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ifeo_debugger_configuration : persistence cross_platform attack_t1546_012 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects image execution option Debugger configuration changes."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.012"
        false_positive_guardrail = "Developer and accessibility tools can configure IFEO; confirm the target binary and tool publisher."
    strings:
        $signal_a = "Image File Execution Options" ascii nocase
        $signal_b = "Debugger" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_appinit_dll_configuration : persistence cross_platform attack_t1546_010 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the AppInit DLL value name with its Windows registry key context."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.010"
        false_positive_guardrail = "Legacy security and accessibility software may use AppInit; verify the complete key path, library signer, and system policy."
    strings:
        $signal_a = "AppInit_DLLs" ascii nocase
        $signal_b = "CurrentVersion\\Windows" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_com_inprocserver_hijack : persistence cross_platform attack_t1546_015 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects COM InprocServer32 registration with a DLL path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.015"
        false_positive_guardrail = "COM server installation is routine; validate CLSID ownership and registered module signer."
    strings:
        $signal_a = "InprocServer32" ascii nocase
        $signal_b = "CLSID" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_cron_reboot_entry : persistence linux attack_t1053_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a cron reboot schedule paired with shell command execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1053.003"
        false_positive_guardrail = "System services and user jobs may run at reboot; validate the crontab owner and command."
    strings:
        $signal_a = "@reboot" ascii nocase
        $signal_b = "/bin/sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_systemd_user_default_target : persistence linux attack_t1543_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a user service enabled for the default target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1543.002"
        false_positive_guardrail = "User applications often install systemd units; confirm unit path, owner, and executable."
    strings:
        $signal_a = "WantedBy=default.target" ascii nocase
        $signal_b = "[Service]" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_macos_launch_agent_autorun : persistence macos attack_t1543_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a LaunchAgent with automatic loading and a program argument."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1543.001"
        false_positive_guardrail = "Legitimate macOS apps install LaunchAgents; verify bundle signature and installation source."
    strings:
        $signal_a = "RunAtLoad" ascii nocase
        $signal_b = "ProgramArguments" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_runonce_registry_write : persistence windows attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs one-time startup registry targeting with registry mutation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Installers use RunOnce; verify executable signer and deployment request."
    strings:
        $signal_a = "\\CurrentVersion\\RunOnce" ascii nocase
        $signal_b = "Set-ItemProperty" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_scheduled_task_xml_logon : persistence windows attack_t1053_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs task XML logon triggers with command execution actions."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1053.005"
        false_positive_guardrail = "Updaters use scheduled tasks; verify task author and command path."
    strings:
        $signal_a = "<LogonTrigger>" ascii nocase
        $signal_b = "<Exec>" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmi_binding_script_consumer : persistence windows attack_t1546_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs WMI event binding with an active script consumer."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.003"
        false_positive_guardrail = "Management agents can use event consumers; verify owner and script content."
    strings:
        $signal_a = "__FilterToConsumerBinding" ascii nocase
        $signal_b = "ActiveScriptEventConsumer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ifeo_silent_exit_monitor : persistence windows attack_t1546_012 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs silent process exit configuration with a monitor process."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1546.012"
        false_positive_guardrail = "Crash diagnostics use exit monitors; verify target and approved debugger."
    strings:
        $signal_a = "SilentProcessExit" ascii nocase
        $signal_b = "MonitorProcess" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_winlogon_shell_registry : persistence windows attack_t1547_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Winlogon registry mutation with shell configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1547.004"
        false_positive_guardrail = "Kiosk imaging may replace the shell; compare the signed image baseline."
    strings:
        $signal_a = "Winlogon /v Shell" ascii nocase
        $signal_b = "reg add" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_startup_shortcut_shell : persistence windows attack_t1547_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs startup folder targeting with shortcut creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1547.009"
        false_positive_guardrail = "Installers create shortcuts; verify target path, signer, and user consent."
    strings:
        $signal_a = "\\Programs\\Startup" ascii nocase
        $signal_b = "CreateShortcut" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_systemd_service_enable : persistence linux attack_t1543_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs system service deployment paths with enablement commands."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1543.002"
        false_positive_guardrail = "Package managers install services; verify package ownership and unit contents."
    strings:
        $signal_a = "/etc/systemd/system/" ascii nocase
        $signal_b = "systemctl enable" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cron_system_spool_write : persistence linux attack_t1053_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cron spool targeting with scheduled file mutation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1053.003"
        false_positive_guardrail = "Scheduling tools update cron files; verify job owner and command destination."
    strings:
        $signal_a = "/var/spool/cron/" ascii nocase
        $signal_b = "write(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_launchdaemon_bootstrap : persistence macos attack_t1543_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs LaunchDaemon deployment with launch control bootstrap."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1543.004"
        false_positive_guardrail = "Signed installers deploy daemons; verify plist ownership and executable signature."
    strings:
        $signal_a = "/Library/LaunchDaemons/" ascii nocase
        $signal_b = "launchctl bootstrap" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_shell_profile_append : persistence linux attack_t1546_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs shell profile targeting with append-mode file access."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "persistence"
        mitre_attack = "T1546.004"
        false_positive_guardrail = "Shell customization writes profiles; inspect appended commands and operator intent."
    strings:
        $signal_a = ".bashrc" ascii nocase
        $signal_b = "open(profile, \"a\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_shell_startup_script : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs UEFI shell startup configuration with an EFI filesystem path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware maintenance can configure shell startup; verify signed image provenance and recovery access."
    strings:
        $signal_a = "startup.nsh" ascii nocase
        $signal_b = "fs0:\\EFI\\" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_smm_protocol_install : persistence windows attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an SMM protocol interface with firmware protocol installation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware development uses SMM protocols; verify capsule provenance and vendor tooling."
    strings:
        $signal_a = "EFI_SMM_BASE2_PROTOCOL" ascii nocase
        $signal_b = "SmmInstallProtocolInterface" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mbr_interrupt_hook_patch : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a boot interrupt hook with a partition-table write operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Boot repair software can modify boot records; verify signed media and recovery procedures."
    strings:
        $signal_a = "INT 13h hook" ascii nocase
        $signal_b = "partition table rewrite" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_windows_boot_manager_image_patch : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows boot-manager targeting with an EFI loader patch."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Boot repair and servicing tools touch these files; verify package provenance and measured-boot state."
    strings:
        $signal_a = "bootmgr" ascii nocase
        $signal_b = "winload.efi patch" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_bootnext_variable_change : persistence windows attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs UEFI boot-order mutation with an EFI load-option record."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware setup utilities manage boot entries; verify the approved device and change request."
    strings:
        $signal_a = "BootOrder" ascii nocase
        $signal_b = "EFI_LOAD_OPTION" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_efi_system_partition_loader_drop : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an EFI system-partition path with the Windows boot manager image."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Operating-system servicing updates boot files; verify signer, update source, and measured-boot status."
    strings:
        $signal_a = "\\EFI\\Microsoft\\Boot\\" ascii nocase
        $signal_b = "bootmgfw.efi" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_grub_initramfs_hook_persistence : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs initramfs modification with a GRUB boot configuration reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Kernel updates regenerate initramfs and GRUB files; verify package ownership and hooks."
    strings:
        $signal_a = "initramfs" ascii nocase
        $signal_b = "grub.cfg" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_secureboot_setupmode_change : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Secure Boot state with firmware Setup Mode detection."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware enrollment can enter Setup Mode; verify physical-presence approval and key enrollment."
    strings:
        $signal_a = "SecureBoot" ascii nocase
        $signal_b = "SetupMode" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_firmware_capsule_rollback_disabled : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs firmware capsule management with rollback protection status."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Vendor update tooling handles capsules; verify firmware signature and downgrade policy."
    strings:
        $signal_a = "FirmwareManagementProtocol" ascii nocase
        $signal_b = "rollback protection disabled" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_efi_variable_filesystem_write : persistence linux attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Linux EFI variable storage with the efivarfs filesystem."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Boot managers and firmware tools access EFI variables; verify the target GUID and change purpose."
    strings:
        $signal_a = "/sys/firmware/efi/efivars" ascii nocase
        $signal_b = "efivarfs" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kernel_boot_image_replacement : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Linux boot-image path with an initramfs deployment reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Kernel package updates replace boot images; verify package signature and host maintenance state."
    strings:
        $signal_a = "/boot/vmlinuz" ascii nocase
        $signal_b = "initramfs" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_containerd_socket_task_creation : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a container runtime socket with direct task creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Container supervisors use runtime sockets; verify the caller, namespace, and task image."
    strings:
        $signal_a = "/run/containerd/containerd.sock" ascii nocase
        $signal_b = "CreateTask" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_container_host_pid_namespace : persistence cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs host PID namespace access with namespace-entry tooling."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node diagnostics may enter host namespaces; verify the privileged workload and operator."
    strings:
        $signal_a = "hostPID: true" ascii nocase
        $signal_b = "nsenter -t 1" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_container_cgroup_release_agent : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs cgroup release-agent configuration with a cgroup mount operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Container runtime tests may configure cgroups; verify host kernel and mount namespace boundaries."
    strings:
        $signal_a = "release_agent" ascii nocase
        $signal_b = "mount -t cgroup" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubernetes_cluster_admin_binding : persistence cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a compact cluster-admin role reference with an unauthenticated Kubernetes group subject."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Verify the unauthenticated subject, role reference, object boundaries, and approval; security tests may quote this combination. Ordinary named administrator bindings do not meet both observations, and raw text does not establish an applied binding or effective privilege."
    strings:
        $signal_a = "roleRef: {kind: ClusterRole, name: cluster-admin}" ascii nocase
        $signal_b = "name: system:unauthenticated" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubelet_anonymous_readonly_port : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs anonymous kubelet access with its legacy read-only port option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Kubelet diagnostics may expose these settings; verify current cluster hardening policy."
    strings:
        $signal_a = "--anonymous-auth=true" ascii nocase
        $signal_b = "--read-only-port=10255" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_container_shell_network_entrypoint : persistence cross_platform attack_t1610 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a shell-based container entrypoint with a remote fetch command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1610"
        false_positive_guardrail = "Container health checks and bootstrap scripts may fetch content; verify image source and pinned artifacts."
    strings:
        $signal_a = "ENTRYPOINT [\"/bin/sh\", \"-c\"]" ascii nocase
        $signal_b = "curl -fsS" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_runtime_setvariable_hook : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs runtime variable-service pointer replacement with runtime variable access."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware instrumentation can replace service pointers; verify image provenance and measured-boot evidence."
    strings:
        $signal_a = "gRT->SetVariable =" ascii nocase
        $signal_b = "EFI_VARIABLE_RUNTIME_ACCESS" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_exit_boot_services_hook : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs boot-service pointer replacement with an exit-boot-services event."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Boot diagnostics may instrument this transition; verify signed loader and callback ownership."
    strings:
        $signal_a = "gBS->ExitBootServices =" ascii nocase
        $signal_b = "EFI_EVENT_GROUP_EXIT_BOOT_SERVICES" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_security_arch_override : persistence cross_platform attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the UEFI security architecture with authentication callback replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Firmware test harnesses can override authentication; verify secure-boot policy and vendor approval."
    strings:
        $signal_a = "EFI_SECURITY2_ARCH_PROTOCOL" ascii nocase
        $signal_b = "FileAuthentication =" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_spi_bios_write_unlock : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs BIOS control register access with disabled SMM write protection."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Vendor flash updates may unlock writes; verify signed update origin and protection restoration."
    strings:
        $signal_a = "BIOS_CNTL" ascii nocase
        $signal_b = "SMM_BWP = 0" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_spi_flash_region_write : persistence linux attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a raw flash device with firmware image programming."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Approved firmware servicing writes flash; verify hardware target, image signature, and recovery plan."
    strings:
        $signal_a = "/dev/mtd0" ascii nocase
        $signal_b = "flashrom -w" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_dxe_dispatch_hook : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs DXE service access with dispatcher pointer replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Firmware debugging may instrument dispatch; validate module signer and expected service pointers."
    strings:
        $signal_a = "EFI_DXE_SERVICES" ascii nocase
        $signal_b = "gDS->Dispatch =" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_dbx_content_replace : persistence windows attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs secure-boot revocation database selection with replacement content."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Signed revocation updates use this interface; verify authenticated content and rollback protection."
    strings:
        $signal_a = "Set-SecureBootUEFI -Name dbx" ascii nocase
        $signal_b = "-ContentFilePath" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_fallback_loader_overwrite : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the default EFI fallback loader path with forced file replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Recovery media deployment can replace fallback loaders; verify signature and approved source media."
    strings:
        $signal_a = "\\EFI\\BOOT\\BOOTX64.EFI" ascii nocase
        $signal_b = "Copy-Item -Force" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_grub_password_check_patch : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs GRUB authentication logic with memory copying."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "GRUB source and debug builds contain these symbols; review authentication changes and package provenance."
    strings:
        $signal_a = "grub_auth_check_authentication" ascii nocase
        $signal_b = "grub_memcpy" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_linux_initramfs_preboot_hook : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an early initramfs hook directory with boot-image regeneration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Disk encryption and storage packages install early hooks; verify package ownership and hook contents."
    strings:
        $signal_a = "/etc/initramfs-tools/scripts/init-premount/" ascii nocase
        $signal_b = "update-initramfs -u" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bcdedit_custom_boot_application : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs boot-entry creation with the boot-application type."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Recovery tooling creates boot applications; verify loader signature and boot-entry approval."
    strings:
        $signal_a = "bcdedit /create" ascii nocase
        $signal_b = "/application BOOTAPP" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_option_rom_pci_patch : persistence cross_platform attack_t1542_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PCI firmware access with option-ROM image pointer replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.002"
        false_positive_guardrail = "PCI diagnostics may inspect option ROMs; verify device firmware and replacement image provenance."
    strings:
        $signal_a = "EFI_PCI_IO_PROTOCOL" ascii nocase
        $signal_b = "RomImage =" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_azure_vm_run_shell_command : persistence cross_platform attack_t1651 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Azure VM remote execution with the shell-script command type."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1651"
        false_positive_guardrail = "Cloud operations use VM run commands; verify caller identity, target VM, and approved script."
    strings:
        $signal_a = "az vm run-command invoke" ascii nocase
        $signal_b = "--command-id RunShellScript" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_serviceaccount_impersonation_binding : persistence cross_platform attack_t1098_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs service-account impersonation with cluster-role binding creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1098.006"
        false_positive_guardrail = "Cluster bootstrap may impersonate service accounts; verify subject permissions and binding scope."
    strings:
        $signal_a = "kubectl --as=system:serviceaccount:" ascii nocase
        $signal_b = "create clusterrolebinding" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_proc_host_root_volume : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a host mount destination with the host init process root path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node recovery workloads may mount host roots; verify admission policy and operator approval."
    strings:
        $signal_a = "mountPath: /host" ascii nocase
        $signal_b = "path: /proc/1/root" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_docker_host_root_chroot : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a full host-root bind mount with a change into that root."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Rescue containers may enter host filesystems; verify image provenance and authorized host access."
    strings:
        $signal_a = "--volume=/:/host" ascii nocase
        $signal_b = "chroot /host" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_crictl_host_mount_namespace : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs CRI container execution with the host mount namespace path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Runtime diagnostics may enter host namespaces; verify target container and approved maintenance."
    strings:
        $signal_a = "crictl exec" ascii nocase
        $signal_b = "nsenter --mount=/proc/1/ns/mnt" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubectl_node_sysadmin_debug : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs node debug workload creation with the sysadmin profile."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node troubleshooting uses privileged debug profiles; verify caller, image, and audit records."
    strings:
        $signal_a = "kubectl debug node/" ascii nocase
        $signal_b = "--profile=sysadmin" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_loadimage_service_hook : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs firmware image-loading pointer replacement with loaded-image protocol access."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Firmware debuggers can intercept loading; verify callback ownership and signed image provenance."
    strings:
        $signal_a = "gBS->LoadImage =" ascii nocase
        $signal_b = "EFI_LOADED_IMAGE_PROTOCOL" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_startimage_entry_hook : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs firmware image-start pointer replacement with an EFI entry-point type."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Boot instrumentation can replace callbacks; verify measured-boot state and approved modules."
    strings:
        $signal_a = "gBS->StartImage =" ascii nocase
        $signal_b = "EFI_IMAGE_ENTRY_POINT" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_secureboot_getvariable_hook : persistence cross_platform attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs runtime variable-read pointer replacement with the Secure Boot variable."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Firmware tests may intercept variable reads; verify returned policy values and vendor authorization."
    strings:
        $signal_a = "gRT->GetVariable =" ascii nocase
        $signal_b = "L\"SecureBoot\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_bootorder_environment_write : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs firmware environment mutation with explicit boot-order selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Approved boot managers modify order; verify the target GUID, loader signature, and change record."
    strings:
        $signal_a = "SetFirmwareEnvironmentVariableExW" ascii nocase
        $signal_b = "L\"BootOrder\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_bootservices_crc_reset : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs boot-service CRC recalculation with clearing the service-table checksum."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Authorized instrumentation recalculates table checksums; inspect preceding pointer changes."
    strings:
        $signal_a = "gBS->CalculateCrc32" ascii nocase
        $signal_b = "gBS->Hdr.CRC32 = 0" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_smm_software_dispatch_handler : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs SMM software dispatch with an explicit software-interrupt selector."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Vendor SMM drivers register handlers normally; verify firmware provenance and handler contents."
    strings:
        $signal_a = "EFI_SMM_SW_DISPATCH2_PROTOCOL" ascii nocase
        $signal_b = "SwSmiInputValue = 0x" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_capsule_persistent_update : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a firmware capsule update call with persistence across reset."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Vendor updates use persistent capsules; verify authenticated content and anti-rollback policy."
    strings:
        $signal_a = "UpdateCapsule(" ascii nocase
        $signal_b = "CAPSULE_FLAGS_PERSIST_ACROSS_RESET" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_platform_key_authenticated_delete : persistence linux attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs EFI variable updating with an authenticated empty platform-key payload."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Key enrollment can remove the platform key; verify physical-presence approval and reenrollment."
    strings:
        $signal_a = "efi-updatevar" ascii nocase
        $signal_b = "-f noPK.auth PK" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_grub_verifier_skip_registration : persistence linux attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs GRUB verifier registration with an explicit verification-skip flag."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "GRUB development builds may contain these symbols; inspect verifier behavior and package signatures."
    strings:
        $signal_a = "grub_verifiers_register" ascii nocase
        $signal_b = "GRUB_VERIFY_FLAGS_SKIP_VERIFICATION" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_dracut_pre_pivot_hook_rebuild : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an early boot pre-pivot hook with forced boot-image regeneration."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Storage and recovery packages install hooks; verify package ownership and generated image contents."
    strings:
        $signal_a = "inst_hook pre-pivot" ascii nocase
        $signal_b = "dracut --force" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bootmgr_integrity_checks_disable : persistence windows attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs boot-manager configuration mutation with disabled image integrity checks."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Driver test environments can relax checks; verify approved test scope and restoration."
    strings:
        $signal_a = "bcdedit /set {bootmgr}" ascii nocase
        $signal_b = "nointegritychecks on" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_efi_custom_loader_registration : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs EFI boot-entry creation with explicit loader selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Operating-system installation registers loaders; verify the EFI image signature and target partition."
    strings:
        $signal_a = "efibootmgr --create" ascii nocase
        $signal_b = "--loader" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aws_ssm_shell_command_dispatch : persistence cross_platform attack_t1651 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Systems Manager remote command dispatch with the shell-script document."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1651"
        false_positive_guardrail = "Fleet maintenance uses SSM; verify caller, instance scope, document integrity, and command audit logs."
    strings:
        $signal_a = "aws ssm send-command" ascii nocase
        $signal_b = "AWS-RunShellScript" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_azure_custom_script_extension : persistence cross_platform attack_t1651 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs VM extension installation with the Custom Script extension name."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1651"
        false_positive_guardrail = "Provisioning installs this extension; verify publisher, script origin, and deployment authorization."
    strings:
        $signal_a = "az vm extension set" ascii nocase
        $signal_b = "--name CustomScript" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_privileged_host_network : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs privileged workload configuration with the host network namespace."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node agents may require both settings; verify admission exceptions and workload image provenance."
    strings:
        $signal_a = "privileged: true" ascii nocase
        $signal_b = "hostNetwork: true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_podman_host_pid_access : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Podman workload creation with host PID namespace access."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Host diagnostics can share PID namespaces; verify operator approval and requested capabilities."
    strings:
        $signal_a = "podman run" ascii nocase
        $signal_b = "--pid=host" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_container_dual_security_profile_disable : persistence linux attack_t1562_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs unconfined seccomp and AppArmor container security profiles."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1562.001"
        false_positive_guardrail = "Debugging can relax both profiles; verify isolated test scope and production policy enforcement."
    strings:
        $signal_a = "--security-opt seccomp=unconfined" ascii nocase
        $signal_b = "--security-opt apparmor=unconfined" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_efi_bootnext_variable_redirect : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a BootNext firmware-variable write with persistent EFI variable attributes."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Firmware provisioning can set a one-time boot target; verify the selected loader and change authorization."
    strings:
        $signal_a = "SetVariable(L\"BootNext\"" ascii nocase
        $signal_b = "EFI_VARIABLE_NON_VOLATILE" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_convert_runtime_pointer_table : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs runtime pointer conversion with a replacement runtime-services table entry."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Firmware relocation code converts pointers; inspect whether the service-table entry is also replaced."
    strings:
        $signal_a = "gRT->ConvertPointer(" ascii nocase
        $signal_b = "RuntimeServices->GetVariable =" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_uefi_loaded_image_device_path_swap : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs loaded-image device-handle mutation with EFI device-path protocol access."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Boot managers resolve device paths during normal loading; verify the assigned handle and image signature."
    strings:
        $signal_a = "LoadedImage->DeviceHandle =" ascii nocase
        $signal_b = "EFI_DEVICE_PATH_PROTOCOL" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_smm_sw_dispatch_handler_install : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs SMM handler installation with a software-dispatch protocol registration."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Vendor firmware registers SMM handlers; verify module provenance and the exact dispatched operation."
    strings:
        $signal_a = "SmmInstallProtocolInterface(" ascii nocase
        $signal_b = "EFI_SMM_SW_DISPATCH2_PROTOCOL" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_firmware_volume_security_core_rewrite : persistence cross_platform attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a security-core firmware-volume file type with a firmware-volume rewrite operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Authenticated capsule updates can rewrite firmware volumes; verify image authentication and rollback policy."
    strings:
        $signal_a = "EFI_FV_FILETYPE_SECURITY_CORE" ascii nocase
        $signal_b = "FvWriteFile(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_secureboot_variable_authentication_skip : persistence cross_platform attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Secure Boot variable handling with an explicit authentication-check bypass marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Firmware test harnesses may bypass authentication; confirm production policy and signed module ownership."
    strings:
        $signal_a = "EFI_GLOBAL_VARIABLE_GUID" ascii nocase
        $signal_b = "SkipAuthenticationCheck = TRUE" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_grub_efi_fallback_loader_replacement : persistence linux attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs GRUB EFI file replacement with the removable-media fallback loader path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Bootloader upgrades replace fallback files; validate package signatures and the mounted EFI system partition."
    strings:
        $signal_a = "grub_install_copy_file(" ascii nocase
        $signal_b = "/EFI/BOOT/BOOTX64.EFI" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_shim_lock_verification_callback_override : persistence linux attack_t1553_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a shim verification callback with a modified GRUB file-verification path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1553.006"
        false_positive_guardrail = "Signed boot components call verification hooks; verify callback integrity and the measured-boot chain."
    strings:
        $signal_a = "shim_lock_verification" ascii nocase
        $signal_b = "grub_file_open(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_efi_runtime_module_force_load : persistence linux attack_t1542_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a kernel EFI runtime module request with forced module loading."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.001"
        false_positive_guardrail = "Kernel support can request platform modules; verify module signing, package ownership, and boot logs."
    strings:
        $signal_a = "efi_runtime_request" ascii nocase
        $signal_b = "request_module(\"efi_" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_early_boot_driver_image_path_override : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an early boot driver entry point with an explicit system-kernel image path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Diagnostic drivers reference kernel images; verify load order, catalog signature, and deployment scope."
    strings:
        $signal_a = "DriverEntry(" ascii nocase
        $signal_b = "\\SystemRoot\\system32\\ntoskrnl.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bcd_early_launch_integrity_relaxation : persistence windows attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a current boot-entry integrity setting change with test-signing enablement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Kernel driver testing may relax integrity checks; verify isolated test scope and restoration records."
    strings:
        $signal_a = "bcdedit /set {current} nointegritychecks" ascii nocase
        $signal_b = "bcdedit /set {current} testsigning on" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_boot_policy_alternate_loader_path : persistence cross_platform attack_t1542_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a boot policy loader override with an alternate EFI image path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1542.003"
        false_positive_guardrail = "Recovery tooling can redirect boot paths; verify the selected image signature and approved recovery action."
    strings:
        $signal_a = "BootPolicy->BootFile =" ascii nocase
        $signal_b = "\\EFI\\Vendor\\Boot\\AlternateX64.efi" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_host_docker_socket_mount : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Kubernetes host Docker socket path with a container-side socket mount."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node agents may require a runtime socket; verify workload identity, image provenance, and admission approval."
    strings:
        $signal_a = "hostPath: /var/run/docker.sock" ascii nocase
        $signal_b = "mountPath: /var/run/docker.sock" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kubelet_host_root_volume_mount : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a host kubelet directory volume with a container mount exposing that node path."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Node maintenance pods may inspect kubelet state; scope access to approved agents and signed images."
    strings:
        $signal_a = "hostPath: /var/lib/kubelet" ascii nocase
        $signal_b = "mountPath: /host/kubelet" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_docker_privileged_sysadmin_capability : persistence cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs privileged Docker execution with the broad system-administration capability."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Container build and diagnostics may need elevated capabilities; verify isolation and remove them afterward."
    strings:
        $signal_a = "docker run --privileged" ascii nocase
        $signal_b = "--cap-add=SYS_ADMIN" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_containerd_kubernetes_task_exec : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Kubernetes containerd namespace with direct task execution selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Cluster operators use ctr for node debugging; verify host access and the selected container identity."
    strings:
        $signal_a = "ctr -n k8s.io tasks exec" ascii nocase
        $signal_b = "--exec-id" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_kube_daemonset_host_pid_namespace : persistence linux attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a DaemonSet workload declaration with host PID namespace access."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Monitoring agents may require host process visibility; validate admission policy and workload ownership."
    strings:
        $signal_a = "kind: DaemonSet" ascii nocase
        $signal_b = "hostPID: true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_docker_api_privileged_container_create : persistence cross_platform attack_t1611 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Docker container-create API request with explicit privileged host configuration."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "persistence"
        mitre_attack = "T1611"
        false_positive_guardrail = "Deployment services create privileged containers for approved agents; verify caller identity and image digest."
    strings:
        $signal_a = "POST /containers/create" ascii nocase
        $signal_b = "HostConfig.Privileged = true" ascii nocase
    condition:
        $signal_a and $signal_b
}
