// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_certutil_remote_decode : lolbins windows attack_t1140 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects certutil URL retrieval combined with content decoding."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1140"
        false_positive_guardrail = "PKI administrators may decode certificate artifacts; confirm the input path and destination."
    strings:
        $signal_a = "certutil" ascii nocase
        $signal_b = "-decode" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mshta_script_protocol : lolbins windows attack_t1218_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects mshta invoked with a script protocol handler."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.005"
        false_positive_guardrail = "Legacy signed HTA applications can use script protocols; validate the HTA publisher and origin."
    strings:
        $signal_a = "mshta.exe" ascii nocase
        $signal_b = "javascript:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rundll32_javascript_handler : lolbins windows attack_t1218_011 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects rundll32 used with a JavaScript protocol handler."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.011"
        false_positive_guardrail = "Some legacy shell workflows invoke registered handlers; verify the command line and parent process."
    strings:
        $signal_a = "rundll32.exe" ascii nocase
        $signal_b = "javascript:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_regsvr32_scriptlet_handler : lolbins windows attack_t1218_010 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects regsvr32 invoking the scriptlet protocol handler."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.010"
        false_positive_guardrail = "COM registration tools may legitimately register script components; validate the referenced file."
    strings:
        $signal_a = "regsvr32.exe" ascii nocase
        $signal_b = "scrobj.dll" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msbuild_inline_task_execution : lolbins windows attack_t1127_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects MSBuild content containing an inline task and code task factory."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1127.001"
        false_positive_guardrail = "Developer build projects commonly use inline tasks; review the project source and provenance."
    strings:
        $signal_a = "CodeTaskFactory" ascii nocase
        $signal_b = "UsingTask" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_installutil_uninstall_mode : lolbins windows attack_t1218_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects InstallUtil launched in uninstall mode with a managed assembly."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218.004"
        false_positive_guardrail = "Software installers and maintenance tools can use uninstall mode; verify the assembly signer."
    strings:
        $signal_a = "InstallUtil.exe" ascii nocase
        $signal_b = "/uninstall" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cmstp_inf_install : lolbins windows attack_t1218_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects CMSTP processing an INF file with quiet and administrator options."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.003"
        false_positive_guardrail = "VPN and connection-profile deployment may use CMSTP; confirm the INF is approved and signed."
    strings:
        $signal_a = "cmstp.exe" ascii nocase
        $signal_b = "/s /au" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmic_process_creation : lolbins windows attack_t1047 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects WMIC process creation using the process call interface."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1047"
        false_positive_guardrail = "Legacy management scripts may create processes with WMIC; validate the administrator and target."
    strings:
        $signal_a = "wmic.exe" ascii nocase
        $signal_b = "process call create" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bitsadmin_job_transfer : lolbins windows attack_t1197 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects BITSAdmin creating a transfer job and adding a remote transfer."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1197"
        false_positive_guardrail = "Software distribution can use BITSAdmin; check the job owner and approved source URL."
    strings:
        $signal_a = "bitsadmin" ascii nocase
        $signal_b = "/transfer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_odbcconf_regsvr_action : lolbins windows attack_t1218_008 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects ODBCConf using a registration action with a DLL reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.008"
        false_positive_guardrail = "Database driver installers can register DLLs; confirm the signed driver package."
    strings:
        $signal_a = "odbcconf.exe" ascii nocase
        $signal_b = "/a regsvr32" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_forfiles_nested_command : lolbins windows attack_t1202 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects ForFiles dispatching a nested command through its execution option."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1202"
        false_positive_guardrail = "File-maintenance scripts may use nested commands; validate the selected paths and parent process."
    strings:
        $signal_a = "forfiles.exe" ascii nocase
        $signal_b = "/c cmd" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_control_panel_cpl_launch : lolbins windows attack_t1218_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Control Panel launched with an explicit CPL module path."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218.002"
        false_positive_guardrail = "Opening a trusted Control Panel applet is normal; verify the module path and signer."
    strings:
        $signal_a = "control.exe" ascii nocase
        $signal_b = ".cpl" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mmc_script_console : lolbins windows attack_t1218_014 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs MMC console execution with a script protocol."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.014"
        false_positive_guardrail = "Approved management consoles may embed scripts; verify console path and publisher."
    strings:
        $signal_a = "mmc.exe" ascii nocase
        $signal_b = "javascript:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mavinject_remote_module : lolbins windows attack_t1218_013 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Mavinject with its remote module injection option."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.013"
        false_positive_guardrail = "Application virtualization may inject modules; verify target and module signer."
    strings:
        $signal_a = "mavinject.exe" ascii nocase
        $signal_b = "/INJECTRUNNING" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pcalua_indirect_launch : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Program Compatibility Assistant with indirect launch arguments."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Compatibility troubleshooting may launch tools; verify the requested executable."
    strings:
        $signal_a = "pcalua.exe" ascii nocase
        $signal_b = "-a C:\\" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_presentationhost_xbap : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PresentationHost with an XBAP application reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Legacy WPF applications use XBAP; verify application origin and trust settings."
    strings:
        $signal_a = "PresentationHost.exe" ascii nocase
        $signal_b = ".xbap" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ieexec_remote_assembly : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs IEExec with a remote HTTP assembly reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Legacy managed deployment can use IEExec; validate endpoint and assembly signature."
    strings:
        $signal_a = "ieexec.exe" ascii nocase
        $signal_b = "https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rundll32_html_application : lolbins windows attack_t1218_011 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Rundll32 with the HTML application export handler."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.011"
        false_positive_guardrail = "Legacy HTML applications may use this handler; inspect arguments and origin."
    strings:
        $signal_a = "rundll32.exe" ascii nocase
        $signal_b = "RunHTMLApplication" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_regsvr32_remote_scriptlet : lolbins windows attack_t1218_010 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Regsvr32 with a remote scriptlet installation argument."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.010"
        false_positive_guardrail = "Approved component deployment may fetch content; verify scriptlet provenance."
    strings:
        $signal_a = "regsvr32.exe" ascii nocase
        $signal_b = "/i:https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bitsadmin_notify_command : lolbins windows attack_t1197 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs BITSAdmin with a job notification command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1197"
        false_positive_guardrail = "Distribution agents can set callbacks; verify job owner and callback path."
    strings:
        $signal_a = "bitsadmin" ascii nocase
        $signal_b = "/SetNotifyCmdLine" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msiexec_remote_package : lolbins windows attack_t1218_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows Installer with a remote package install argument."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.007"
        false_positive_guardrail = "Enterprise deployment may install remote packages; verify the signed MSI source."
    strings:
        $signal_a = "msiexec.exe" ascii nocase
        $signal_b = "/i https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hh_compiled_help_launch : lolbins windows attack_t1218_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the HTML Help host with compiled help content."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218.001"
        false_positive_guardrail = "Help viewers open CHM files normally; inspect source zone and embedded actions."
    strings:
        $signal_a = "hh.exe" ascii nocase
        $signal_b = ".chm" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msxsl_remote_stylesheet : lolbins windows attack_t1218_010 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the MSXSL host with a remote stylesheet reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.010"
        false_positive_guardrail = "Legacy XML workflows may load remote stylesheets; verify the host, signer, and fetched document."
    strings:
        $signal_a = "msxsl.exe" ascii nocase
        $signal_b = "http://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_regasm_codebase_load : lolbins windows attack_t1218_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs RegAsm registration with an external assembly codebase."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.009"
        false_positive_guardrail = "Managed component deployment can register assemblies; verify the assembly source and publisher."
    strings:
        $signal_a = "regasm.exe" ascii nocase
        $signal_b = "/codebase" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_regsvcs_forced_install : lolbins windows attack_t1218_009 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs forced RegSvcs installation with its managed services assembly marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218.009"
        false_positive_guardrail = "Enterprise installers use RegSvcs; verify the signed assembly and deployment context."
    strings:
        $signal_a = "regsvcs.exe /fc" ascii nocase
        $signal_b = "System.EnterpriseServices" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_desktopimgdownldr_remote_asset : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Desktop Image Downloader with a remote asset URL."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Windows personalization may retrieve remote assets; verify destination and parent process."
    strings:
        $signal_a = "desktopimgdownldr.exe" ascii nocase
        $signal_b = "https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pubprn_script_protocol : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the PubPrn script host with a script protocol target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Printer administration may invoke script handlers; verify the selected printer and script origin."
    strings:
        $signal_a = "pubprn.vbs" ascii nocase
        $signal_b = "script:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_dnscmd_serverlevel_plugin : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs DNS server configuration with a server-level plugin path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "DNS maintenance can configure plugins; verify the change ticket and signed DLL."
    strings:
        $signal_a = "dnscmd.exe" ascii nocase
        $signal_b = "/config /serverlevelplugindll" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmic_xsl_transformation : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs WMIC execution with an XSL transformation source."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Inventory scripts may format output with XSL; verify the stylesheet source and execution context."
    strings:
        $signal_a = "wmic.exe" ascii nocase
        $signal_b = "/format:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msiexec_custom_action_dll : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows Installer execution with a custom action library."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Installers legitimately run custom actions; verify package signature and source."
    strings:
        $signal_a = "msiexec.exe" ascii nocase
        $signal_b = "CustomAction" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_odbcconf_external_config : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ODBCConf with an explicitly selected configuration file."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Database driver setup may load configuration files; verify package ownership and file provenance."
    strings:
        $signal_a = "odbcconf.exe" ascii nocase
        $signal_b = "/f:setup.rsp" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wscript_remote_script_reference : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows Script Host with an HTTP script reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Managed scripts may be centrally hosted; verify the endpoint and script signature."
    strings:
        $signal_a = "wscript.exe" ascii nocase
        $signal_b = "http://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_control_rundll_handler_pair : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the Control host with its Rundll handler option."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Control Panel applets can dispatch handlers; verify the target module and signer."
    strings:
        $signal_a = "control.exe" ascii nocase
        $signal_b = "rundll32" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_forfiles_cmd_proxy : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs file-selection automation with an embedded command interpreter."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Maintenance jobs may run per-file commands; verify selected directory and command provenance."
    strings:
        $signal_a = "forfiles /p" ascii nocase
        $signal_b = "/c \"cmd /c" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_appv_publishing_scriptlet : lolbins windows attack_t1216 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the App-V publishing script with a scriptlet moniker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1216"
        false_positive_guardrail = "App-V administration uses the signed script; verify parameters and referenced scriptlet origin."
    strings:
        $signal_a = "SyncAppvPublishingServer.vbs" ascii nocase
        $signal_b = "GetObject(\"script:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bash_network_interactive_shell : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Bash network redirection with an interactive shell."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Authorized connectivity exercises can use this pair; verify endpoint ownership and session approval."
    strings:
        $signal_a = "/dev/tcp/" ascii nocase
        $signal_b = "bash -i" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_awk_network_coprocess : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs AWK network socket syntax with bidirectional coprocess input."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "AWK network utilities may use coprocesses; inspect destination and generated commands."
    strings:
        $signal_a = "/inet/tcp/" ascii nocase
        $signal_b = "|& getline" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_perl_socket_shell_exec : lolbins cross_platform attack_t1059 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Perl internet sockets with shell replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "lolbins"
        mitre_attack = "T1059"
        false_positive_guardrail = "Approved terminal tooling can open shells; verify remote endpoint and operator session."
    strings:
        $signal_a = "IO::Socket::INET" ascii nocase
        $signal_b = "exec(\"/bin/sh\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ruby_socket_shell_exec : lolbins cross_platform attack_t1059 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Ruby TCP sockets with shell replacement."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "lolbins"
        mitre_attack = "T1059"
        false_positive_guardrail = "Remote support tools may bridge terminals; verify user consent and endpoint ownership."
    strings:
        $signal_a = "TCPSocket.new" ascii nocase
        $signal_b = "exec \"/bin/sh\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_descriptor_pty_shell : lolbins cross_platform attack_t1059_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Python descriptor redirection with pseudo-terminal spawning."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "lolbins"
        mitre_attack = "T1059.006"
        false_positive_guardrail = "Terminal multiplexers use descriptor and PTY APIs; verify socket origin and intended child process."
    strings:
        $signal_a = "os.dup2(" ascii nocase
        $signal_b = "pty.spawn(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msbuild_codetask_inline_assembly : lolbins windows attack_t1127_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs MSBuild inline code task selection with an assembly reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1127.001"
        false_positive_guardrail = "Build systems legitimately use inline tasks; verify project origin and referenced assembly."
    strings:
        $signal_a = "TaskFactory=\"CodeTaskFactory\"" ascii nocase
        $signal_b = "AssemblyFile=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_mshta_vbscript_execute : lolbins windows attack_t1218_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs MSHTA inline VBScript dispatch with dynamic execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.005"
        false_positive_guardrail = "Legacy administrative wrappers can execute VBScript; inspect source and parent process."
    strings:
        $signal_a = "mshta vbscript:" ascii nocase
        $signal_b = "Execute(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cscript_jscript_scriptlet : lolbins windows attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs explicit JScript host selection with a scriptlet moniker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Legacy automation may use monikers; verify referenced content and signed host script."
    strings:
        $signal_a = "cscript.exe //E:jscript" ascii nocase
        $signal_b = "GetObject(\"script:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_scriptlet_uninstall_silent_flags : lolbins windows attack_t1218_010 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the scriptlet runtime library with silent no-registration install flags."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.010"
        false_positive_guardrail = "COM component servicing may use these flags; verify install target and deployment approval."
    strings:
        $signal_a = "scrobj.dll" ascii nocase
        $signal_b = "/u /n /s /i:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bash_history_disable_pair : lolbins linux attack_t1562_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs discarded shell history storage with disabled history recording."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1562.003"
        false_positive_guardrail = "Ephemeral shells may avoid history for privacy; verify operator identity and independent session logging."
    strings:
        $signal_a = "HISTFILE=/dev/null" ascii nocase
        $signal_b = "set +o history" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_diskshadow_script_exec_proxy : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs DiskShadow script selection with an external command directive."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Backup automation can invoke commands; verify script ownership and the requested child executable."
    strings:
        $signal_a = "diskshadow.exe /s" ascii nocase
        $signal_b = "exec C:\\" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ftp_script_command_escape : lolbins windows attack_t1059_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs FTP command-file mode with a command-interpreter shell escape."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.003"
        false_positive_guardrail = "Legacy transfer scripts can use shell escapes; verify command-file provenance and local actions."
    strings:
        $signal_a = "ftp.exe -s:" ascii nocase
        $signal_b = "!cmd.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msxsl_inline_script_block : lolbins windows attack_t1220 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the XML transformation host with an embedded stylesheet script block."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1220"
        false_positive_guardrail = "Legacy XML tools execute extension scripts; review stylesheet origin and script contents."
    strings:
        $signal_a = "msxsl.exe" ascii nocase
        $signal_b = "msxsl:script" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wmic_inline_script_stylesheet : lolbins windows attack_t1220 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs WMIC stylesheet selection with a Microsoft script extension element."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1220"
        false_positive_guardrail = "Inventory templates may contain script extensions; verify stylesheet trust and operator intent."
    strings:
        $signal_a = "wmic /format:" ascii nocase
        $signal_b = "ms:script" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_verclsid_class_activation : lolbins windows attack_t1218_012 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs shell class validation with explicit COM class selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.012"
        false_positive_guardrail = "Shell extension validation uses COM activation; verify class registration and loaded module signatures."
    strings:
        $signal_a = "verclsid.exe" ascii nocase
        $signal_b = "/C {" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msdt_browse_file_parameter : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the diagnostic host with a browse-for-file troubleshooting parameter."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Legacy support packages use diagnostic parameters; verify package source and parameter contents."
    strings:
        $signal_a = "msdt.exe" ascii nocase
        $signal_b = "IT_BrowseForFile=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_regini_runonce_configuration : lolbins windows attack_t1547_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the registry initialization utility with a one-time startup key."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1547.001"
        false_positive_guardrail = "Installers configure RunOnce entries; verify initialization file ownership and startup command signatures."
    strings:
        $signal_a = "regini.exe" ascii nocase
        $signal_b = "CurrentVersion\\RunOnce" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_find_shell_exec_action : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs rooted file traversal with a shell execution action."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Maintenance jobs can execute per-file actions; inspect selected paths and shell arguments."
    strings:
        $signal_a = "find /" ascii nocase
        $signal_b = "-exec /bin/sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_sed_shell_execute_command : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs quiet stream editing with a shell execution command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "GNU sed maintenance scripts may execute commands; verify input trust and script provenance."
    strings:
        $signal_a = "sed -n" ascii nocase
        $signal_b = "e /bin/sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_openssl_external_engine_load : lolbins cross_platform attack_t1129 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs certificate request processing with an absolute-path engine selection."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1129"
        false_positive_guardrail = "Hardware security modules use engines; verify library signatures and trusted installation paths."
    strings:
        $signal_a = "openssl req" ascii nocase
        $signal_b = "-engine /" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_busybox_netcat_shell : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the BusyBox network utility with a shell execution option."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Authorized network exercises may bridge shells; verify endpoint ownership and session approval."
    strings:
        $signal_a = "busybox nc" ascii nocase
        $signal_b = "-e /bin/sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_xargs_null_shell_dispatch : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs null-delimited argument dispatch with a shell command interpreter."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Batch maintenance commonly uses shells; verify argument provenance and effective command expansion."
    strings:
        $signal_a = "xargs -0" ascii nocase
        $signal_b = "/bin/sh -c" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hh_chm_registered_protocol_launch : lolbins windows attack_t1218_011 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the HTML Help host with an explicit compiled-help protocol launch marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.011"
        false_positive_guardrail = "Help systems open signed CHM documentation; validate the file origin and embedded navigation target."
    strings:
        $signal_a = "hh.exe mk:@MSITStore:" ascii nocase
        $signal_b = ".chm::/index.htm" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ieexec_remote_application_cache_launch : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs the Internet Explorer execution proxy with remote application assembly loading."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "Legacy ClickOnce workflows launch managed apps; verify publisher trust and remote deployment metadata."
    strings:
        $signal_a = "IEExec.exe" ascii nocase
        $signal_b = "ApplicationTrust.DownloadedFrom" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_rundll32_advpack_inf_section_dispatch : lolbins windows attack_t1218_011 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Rundll32 AdvPack dispatch with an INF section registration directive."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.011"
        false_positive_guardrail = "Installers register trusted controls through AdvPack; verify the INF source and referenced module signatures."
    strings:
        $signal_a = "rundll32.exe advpack.dll,LaunchINFSection" ascii nocase
        $signal_b = "RegisterOCXs" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_msiexec_remote_package_install : lolbins windows attack_t1218_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows Installer execution with a network-hosted package installation path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1218.007"
        false_positive_guardrail = "Managed software deployment may install from HTTPS shares; validate signer, origin, and change record."
    strings:
        $signal_a = "msiexec.exe /package https://" ascii nocase
        $signal_b = "REBOOT=ReallySuppress" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_presentationhost_pack_uri_activation : lolbins windows attack_t1218 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PresentationHost activation with an application-package URI reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1218"
        false_positive_guardrail = "WPF applications can use PresentationHost; verify package origin and the signed application manifest."
    strings:
        $signal_a = "PresentationHost.exe" ascii nocase
        $signal_b = "pack://application:,,,/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_encoded_scriptblock_file_write : lolbins windows attack_t1059_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs encoded PowerShell input with a script-block file output operation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.001"
        false_positive_guardrail = "Deployment tooling may write decoded scripts; inspect the resulting content and deployment provenance."
    strings:
        $signal_a = "powershell.exe -EncodedCommand" ascii nocase
        $signal_b = "Set-Content -Path $env:TEMP" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_powershell_type_accelerator_native_delegate : lolbins windows attack_t1059_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PowerShell native delegate creation with unmanaged function-pointer invocation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.001"
        false_positive_guardrail = "Interoperability libraries can create delegates; review the native target and signed script source."
    strings:
        $signal_a = "[System.Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer" ascii nocase
        $signal_b = "Add-Type -MemberDefinition" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_bash_env_noninteractive_rc_dispatch : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a non-interactive Bash invocation with an externally supplied startup file."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Automation uses BASH_ENV for controlled initialization; verify ownership and contents of the referenced file."
    strings:
        $signal_a = "BASH_ENV=" ascii nocase
        $signal_b = "bash --noprofile -c" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_awk_pipe_command_shell_dispatch : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs AWK command piping with an explicit shell interpreter command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Inventory and log-processing scripts may invoke system commands; validate input provenance and arguments."
    strings:
        $signal_a = "awk 'BEGIN { system(" ascii nocase
        $signal_b = "/bin/sh -c" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_perl_environment_module_autoload : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Perl environment module loading with a shell command dispatch marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Perl launch options can preload trusted instrumentation; verify environment inheritance and module path."
    strings:
        $signal_a = "PERL5OPT=-M" ascii nocase
        $signal_b = "IPC::Open3" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_startup_hook_command_exec : lolbins cross_platform attack_t1059_006 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Python startup customization with an explicit command-execution module call."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.006"
        false_positive_guardrail = "Python environments use sitecustomize for approved instrumentation; verify package ownership and imported code."
    strings:
        $signal_a = "sitecustomize.py" ascii nocase
        $signal_b = "subprocess.run(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_wscript_encoded_javascript_eval : lolbins windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Windows Script Host execution with encoded JScript dynamic evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Legacy administration scripts may use JScript; inspect decoded source and verify publisher and origin."
    strings:
        $signal_a = "wscript.exe //E:jscript" ascii nocase
        $signal_b = "eval(unescape(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cscript_wsf_javascript_com_dispatch : lolbins windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Windows Script File JScript job with COM process-object creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "WSF automation can dispatch approved COM objects; review the selected job and child-process command."
    strings:
        $signal_a = "cscript.exe //job:" ascii nocase
        $signal_b = "new ActiveXObject(\"WScript.Shell\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cmd_for_loop_environment_reconstruction : lolbins windows attack_t1059_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs nested command expansion with delayed environment-variable reconstruction."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "lolbins"
        mitre_attack = "T1059.003"
        false_positive_guardrail = "Batch installers use delayed expansion for paths; inspect the expanded command and parent process."
    strings:
        $signal_a = "cmd.exe /v:on /c for" ascii nocase
        $signal_b = "!VAR:~" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_busybox_shell_profile_command_hook : lolbins linux attack_t1059_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs BusyBox shell launch with a custom profile hook that dispatches a child command."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.004"
        false_positive_guardrail = "Embedded appliances customize shell startup; verify profile ownership and whether the hook is expected."
    strings:
        $signal_a = "busybox ash --login" ascii nocase
        $signal_b = "ENV=/tmp/.ashrc" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_hta_scriptlet_remote_moniker_dispatch : lolbins windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs HTA script execution with a remote scriptlet moniker and explicit dispatch call."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "lolbins"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Signed enterprise HTAs may consume remote scriptlets; validate certificate, host allowlist, and contents."
    strings:
        $signal_a = "mshta.exe vbscript:" ascii nocase
        $signal_b = "GetObject(\"script:https://" ascii nocase
    condition:
        $signal_a and $signal_b
}
