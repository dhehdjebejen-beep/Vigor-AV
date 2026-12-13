// Conservative, static indicators for common malware tooling and tradecraft.
// Rules are signals for triage; none executes files or claims attribution.

rule powershell_obfuscation {
 meta: category = "PowerShell" severity = "suspicious"
 strings: $iex = "IEX" nocase $b64 = "FromBase64String" nocase $enc = "-EncodedCommand" nocase $invoke = "Invoke-Expression" nocase
 condition: 2 of them
}
rule lolbins {
 meta: category = "LOLBins" severity = "suspicious"
 strings: $bitsadmin = "bitsadmin" nocase $certutil = "certutil" nocase $mshta = "mshta" nocase $regsvr = "regsvr32" nocase
 condition: 2 of them
}
rule credential_indicators {
 meta: category = "Credentials" severity = "malicious"
 strings: $sam = "\\SAM" nocase $lsass = "lsass.exe" nocase $mimikatz = "sekurlsa::logonpasswords" nocase
 condition: $mimikatz or ($sam and $lsass)
}
rule ransomware_indicators {
 meta: category = "Ransomware" severity = "malicious"
 strings: $shadow = "vssadmin delete shadows" nocase $encrypt = "EncryptFile" nocase $ransom = "YOUR FILES ARE ENCRYPTED" nocase
 condition: $shadow or ($encrypt and $ransom)
}
rule shellcode_patterns {
 meta: category = "Shellcode" severity = "malicious"
 strings:
   $linux_exec = { 31 C0 50 68 2F 2F 73 68 68 2F 62 69 6E 89 E3 50 53 89 E1 B0 0B CD 80 }
   $windows_loader = { FC E8 ?? ?? ?? ?? 60 89 E5 31 C0 64 8B 50 30 }
 condition: any of them
}

rule packer_upx_sections {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "UPX0" nocase $b = "UPX1" nocase
 condition: $a and $b
}
rule packer_aspack_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = ".aspack" nocase $b = "ASPack" nocase
 condition: $a and $b
}
rule packer_themida_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "Themida" nocase $b = "WinLicense" nocase
 condition: $a and $b
}
rule packer_vmprotect_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "VMProtect" nocase
 condition: $a
}
rule packer_mpress_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = ".MPRESS1" nocase $b = ".MPRESS2" nocase
 condition: $a or $b
}
rule packer_fsg_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "FSG!" nocase
 condition: $a
}
rule packer_pecompact_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "PECompact2" nocase
 condition: $a
}
rule packer_petite_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "Petite" nocase $b = "PEncrypt" nocase
 condition: $a and $b
}
rule packer_armadillo_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "Armadillo" nocase $b = "Silicon Realms" nocase
 condition: $a and $b
}
rule packer_enigma_marker {
 meta: category = "Packer" severity = "suspicious"
 strings: $a = "Enigma Protector" nocase
 condition: $a
}

rule webshell_php_eval_post {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "eval($_POST" nocase
 condition: $a
}
rule webshell_php_assert_request {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "assert($_REQUEST" nocase
 condition: $a
}
rule webshell_php_shell_exec {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "shell_exec(" nocase $b = "$_POST" nocase
 condition: $a and $b
}
rule webshell_php_system_get {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "system($_GET" nocase
 condition: $a
}
rule webshell_php_eval_base64 {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "base64_decode(" nocase $b = "eval(" nocase
 condition: $a and $b
}
rule webshell_php_upload_handler {
 meta: category = "Webshell" severity = "suspicious"
 strings: $a = "move_uploaded_file" nocase $b = "$_FILES" nocase $c = "eval(" nocase $d = "base64_decode" nocase
 condition: all of them
}
rule webshell_asp_command_shell {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "WScript.Shell" nocase $b = "Request(" nocase $c = "cmd.exe" nocase
 condition: $a and $b and $c
}
rule webshell_jsp_runtime_exec {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "Runtime.getRuntime().exec" nocase $b = "request.getParameter" nocase
 condition: $a and $b
}
rule webshell_c99_family_marker {
 meta: category = "Webshell" severity = "malicious"
 strings: $a = "c99shell" nocase
 condition: $a
}

rule persistence_registry_run_key {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase $b = "reg add" nocase
 condition: $a and $b
}
rule persistence_registry_runonce_key {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "CurrentVersion\\RunOnce" nocase $b = "reg add" nocase
 condition: $a and $b
}
rule persistence_schtasks_create {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "schtasks" nocase $b = "/create" nocase
 condition: $a and $b
}
rule persistence_service_install {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "sc.exe create" nocase $b = "binPath=" nocase
 condition: $a and $b
}
rule persistence_powershell_scheduled_task {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "Register-ScheduledTask" nocase $b = "New-ScheduledTaskAction" nocase
 condition: $a and $b
}
rule persistence_wmi_event_subscription {
 meta: category = "Persistence" severity = "malicious"
 strings: $a = "__EventFilter" nocase $b = "CommandLineEventConsumer" nocase
 condition: $a and $b
}
rule persistence_cron_remote_command {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "/etc/cron" nocase $b = "curl " nocase $c = "| sh" nocase
 condition: $a and $b and $c
}
rule persistence_systemd_service_enable {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "ExecStart=" nocase $b = "systemctl enable" nocase $c = "curl " nocase $d = "| sh" nocase
 condition: all of them
}
rule persistence_launch_agent_payload {
 meta: category = "Persistence" severity = "suspicious"
 strings: $a = "LaunchAgents" nocase $b = "ProgramArguments" nocase $c = "/bin/sh" nocase $d = "curl " nocase
 condition: all of them
}

rule evasion_amsi_reflection_patch {
 meta: category = "Evasion" severity = "malicious"
 strings: $a = "AmsiUtils" nocase $b = "amsiInitFailed" nocase
 condition: $a and $b
}
rule evasion_amsi_scanbuffer_patch {
 meta: category = "Evasion" severity = "malicious"
 strings: $a = "AmsiScanBuffer" nocase $b = "VirtualProtect" nocase
 condition: $a and $b
}
rule evasion_etw_patch {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "EtwEventWrite" nocase $b = "VirtualProtect" nocase
 condition: $a and $b
}
rule evasion_powershell_logging_disable {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "ScriptBlockLogging" nocase $b = "Disable" nocase $c = "CurrentUser" nocase
 condition: $a and $b and $c
}
rule evasion_defender_realtime_disable {
 meta: category = "Evasion" severity = "malicious"
 strings: $a = "Set-MpPreference" nocase $b = "DisableRealtimeMonitoring" nocase $c = "$true" nocase
 condition: $a and $b and $c
}
rule evasion_debugger_checks {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "IsDebuggerPresent" nocase $b = "CheckRemoteDebuggerPresent" nocase
 condition: $a and $b
}
rule evasion_debug_port_query {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "NtQueryInformationProcess" nocase $b = "ProcessDebugPort" nocase
 condition: $a and $b
}
rule evasion_sandbox_vendor_checks {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "VMware" nocase $b = "VirtualBox" nocase $c = "IsDebuggerPresent" nocase
 condition: $c and ($a or $b)
}
rule evasion_sleep_acceleration_check {
 meta: category = "Evasion" severity = "suspicious"
 strings: $a = "GetTickCount64" nocase $b = "Sleep" nocase $c = "NtDelayExecution" nocase
 condition: $a and ($b or $c)
}

rule dropper_powershell_download_execute {
 meta: category = "Dropper" severity = "malicious"
 strings: $a = "DownloadString" nocase $b = "Invoke-Expression" nocase
 condition: $a and $b
}
rule dropper_powershell_webrequest_file {
 meta: category = "Dropper" severity = "suspicious"
 strings: $a = "Invoke-WebRequest" nocase $b = "-OutFile" nocase $c = "Start-Process" nocase $d = "Invoke-Item" nocase
 condition: $a and $b and ($c or $d)
}
rule dropper_certutil_decode_download {
 meta: category = "Dropper" severity = "suspicious"
 strings: $a = "certutil" nocase $b = "-urlcache" nocase $c = "-decode" nocase
 condition: $a and $b and $c
}
rule dropper_bitsadmin_remote_job {
 meta: category = "Dropper" severity = "suspicious"
 strings: $a = "bitsadmin" nocase $b = "/transfer" nocase $c = "http" nocase
 condition: $a and $b and $c
}
rule dropper_mshta_remote_script {
 meta: category = "Dropper" severity = "malicious"
 strings: $a = "mshta" nocase $b = "javascript:" nocase $c = "http" nocase
 condition: $a and $b and $c
}
rule dropper_regsvr32_scriptlet {
 meta: category = "Dropper" severity = "malicious"
 strings: $a = "regsvr32" nocase $b = "scrobj.dll" nocase
 condition: $a and $b
}
rule dropper_rundll32_html_application {
 meta: category = "Dropper" severity = "suspicious"
 strings: $a = "rundll32" nocase $b = "RunHTMLApplication" nocase
 condition: $a and $b
}
rule dropper_shell_base64_temp_exec {
 meta: category = "Dropper" severity = "suspicious"
 strings: $a = "base64 -d" nocase $b = "/tmp/" nocase $c = "chmod +x" nocase
 condition: $a and $b and $c
}
rule dropper_curl_pipe_shell {
 meta: category = "Dropper" severity = "malicious"
 strings: $a = "curl " nocase $b = "| bash" nocase
 condition: $a and $b
}

rule macro_word_autoopen_shell {
 meta: category = "Macro" severity = "malicious"
 strings: $a = "AutoOpen" nocase $b = "Shell(" nocase
 condition: $a and $b
}
rule macro_word_document_open_script_host {
 meta: category = "Macro" severity = "suspicious"
 strings: $a = "Document_Open" nocase $b = "WScript.Shell" nocase
 condition: $a and $b
}
rule macro_excel_open_remote_request {
 meta: category = "Macro" severity = "suspicious"
 strings: $a = "Workbook_Open" nocase $b = "WinHttpRequest" nocase
 condition: $a and $b
}
rule macro_auto_open_command {
 meta: category = "Macro" severity = "malicious"
 strings: $a = "Auto_Open" nocase $b = "Shell(" nocase
 condition: $a and $b
}
rule macro_vba_file_dropper {
 meta: category = "Macro" severity = "suspicious"
 strings: $a = "CreateObject(" nocase $b = "Scripting.FileSystemObject" nocase $c = "CreateTextFile" nocase
 condition: $a and $b and $c
}
rule macro_vba_powershell_launch {
 meta: category = "Macro" severity = "malicious"
 strings: $a = "CreateObject(" nocase $b = "WScript.Shell" nocase $c = "powershell" nocase
 condition: $a and $b and $c
}
rule macro_excel_formula_url_exec {
 meta: category = "Macro" severity = "suspicious"
 strings: $a = "WEBSERVICE(" nocase $b = "HYPERLINK(" nocase $c = "cmd.exe" nocase
 condition: $c and ($a or $b)
}
rule macro_vba_project_access {
 meta: category = "Macro" severity = "suspicious"
 strings: $a = "VBProject" nocase $b = "CodeModule" nocase $c = "InsertLines" nocase
 condition: $a and $b and $c
}

rule credential_mimikatz_logonpasswords {
 meta: category = "Credentials" severity = "malicious"
 strings: $a = "sekurlsa::logonpasswords" nocase
 condition: $a
}
rule credential_mimikatz_lsadump_sam {
 meta: category = "Credentials" severity = "malicious"
 strings: $a = "lsadump::sam" nocase
 condition: $a
}
rule credential_lsass_minidump {
 meta: category = "Credentials" severity = "malicious"
 strings: $a = "MiniDump" nocase $b = "lsass.exe" nocase
 condition: $a and $b
}
rule credential_comsvcs_minidump {
 meta: category = "Credentials" severity = "malicious"
 strings: $a = "comsvcs.dll" nocase $b = "MiniDump" nocase
 condition: $a and $b
}
rule credential_dpapi_masterkey_dump {
 meta: category = "Credentials" severity = "suspicious"
 strings: $a = "dpapi::masterkey" nocase $b = "sekurlsa" nocase
 condition: $a and $b
}

rule ransomware_shadow_copy_delete {
 meta: category = "Ransomware" severity = "malicious"
 strings: $a = "vssadmin" nocase $b = "delete shadows" nocase $c = "/quiet" nocase
 condition: $a and $b and $c
}
rule ransomware_boot_recovery_disable {
 meta: category = "Ransomware" severity = "malicious"
 strings: $a = "bcdedit" nocase $b = "recoveryenabled no" nocase $c = "bootstatuspolicy ignoreallfailures" nocase
 condition: $a and $b and $c
}
rule ransomware_backup_catalog_delete {
 meta: category = "Ransomware" severity = "malicious"
 strings: $a = "wbadmin" nocase $b = "delete catalog" nocase
 condition: $a and $b
}
rule ransomware_recycle_bin_purge {
 meta: category = "Ransomware" severity = "suspicious"
 strings: $a = "Clear-RecycleBin" nocase $b = "-Force" nocase $c = "vssadmin" nocase
 condition: $a and $b and $c
}
rule ransomware_encrypt_then_note {
 meta: category = "Ransomware" severity = "suspicious"
 strings: $a = "CryptEncrypt" nocase $b = "YOUR FILES ARE ENCRYPTED" nocase
 condition: $a and $b
}

// Iteration 1: corroborated static combinations, including UTF-16LE scripts.

rule evasion_defender_temp_exclusion {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "Add-MpPreference" nocase ascii wide
   $p1 = "-ExclusionPath" nocase ascii wide
   $p2 = "$env:TEMP" nocase ascii wide
 condition: all of them
}

rule evasion_defender_script_scanning {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "Set-MpPreference" nocase ascii wide
   $p1 = "-DisableScriptScanning" nocase ascii wide
   $p2 = "$true" nocase ascii wide
 condition: all of them
}

rule evasion_security_log_clear {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "wevtutil" nocase ascii wide
   $p1 = " cl " nocase ascii wide
   $p2 = "Security" nocase ascii wide
 condition: all of them
}

rule evasion_powershell_security_log_clear {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "Clear-EventLog" nocase ascii wide
   $p1 = "-LogName" nocase ascii wide
   $p2 = "Security" nocase ascii wide
 condition: all of them
}

rule ransomware_wmi_shadow_delete {
 meta: category = "Ransomware" severity = "malicious"
 strings:
   $p0 = "wmic" nocase ascii wide
   $p1 = "shadowcopy" nocase ascii wide
   $p2 = "delete" nocase ascii wide
 condition: all of them
}

rule ransomware_powershell_shadow_delete {
 meta: category = "Ransomware" severity = "malicious"
 strings:
   $p0 = "Win32_ShadowCopy" nocase ascii wide
   $p1 = "Remove-WmiObject" nocase ascii wide
 condition: all of them
}

rule credential_registry_hive_pair {
 meta: category = "Credentials" severity = "malicious"
 strings:
   $p0 = "reg save" nocase ascii wide
   $p1 = "HKLM\\SAM" nocase ascii wide
   $p2 = "HKLM\\SYSTEM" nocase ascii wide
 condition: all of them
}

rule credential_ntds_install_media {
 meta: category = "Credentials" severity = "malicious"
 strings:
   $p0 = "ntdsutil" nocase ascii wide
   $p1 = "activate instance ntds" nocase ascii wide
   $p2 = "ifm" nocase ascii wide
 condition: all of them
}

rule dropper_regsvr32_remote_scriptlet {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "regsvr32" nocase ascii wide
   $p1 = "/i:http" nocase ascii wide
   $p2 = "scrobj.dll" nocase ascii wide
 condition: all of them
}

rule dropper_mshta_vbscript_execute {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "mshta" nocase ascii wide
   $p1 = "vbscript:" nocase ascii wide
   $p2 = "Execute(" nocase ascii wide
 condition: all of them
}

rule dropper_msbuild_inline_loader {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "UsingTask" nocase ascii wide
   $p1 = "CodeTaskFactory" nocase ascii wide
   $p2 = "FromBase64String" nocase ascii wide
 condition: all of them
}

rule dropper_installutil_uninstall_loader {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "/LogToConsole=false" nocase ascii wide
   $p1 = "/U" nocase ascii wide
   $p2 = "System.Configuration.Install" nocase ascii wide
 condition: all of them
}

rule dropper_javascript_com_stream {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "ActiveXObject" nocase ascii wide
   $p1 = "ADODB.Stream" nocase ascii wide
   $p2 = "SaveToFile" nocase ascii wide
   $p3 = "WScript.Shell" nocase ascii wide
 condition: all of them
}

rule dropper_vbscript_http_stream {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "Microsoft.XMLHTTP" nocase ascii wide
   $p1 = "ADODB.Stream" nocase ascii wide
   $p2 = "SaveToFile" nocase ascii wide
   $p3 = ".Run" nocase ascii wide
 condition: all of them
}

rule dropper_python_compressed_exec {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "exec(" nocase ascii wide
   $p1 = "base64.b64decode" nocase ascii wide
   $p2 = "zlib.decompress" nocase ascii wide
 condition: all of them
}

rule dropper_python_remote_pickle {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "pickle.loads" nocase ascii wide
   $p1 = "requests.get" nocase ascii wide
   $p2 = ".content" nocase ascii wide
 condition: all of them
}

rule macro_native_memory_thread {
 meta: category = "Macro" severity = "malicious"
 strings:
   $p0 = "VirtualAlloc" nocase ascii wide
   $p1 = "RtlMoveMemory" nocase ascii wide
   $p2 = "CreateThread" nocase ascii wide
 condition: all of them
}

rule dropper_powershell_reflection_entry {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "Assembly]::Load" nocase ascii wide
   $p1 = "FromBase64String" nocase ascii wide
   $p2 = ".EntryPoint" nocase ascii wide
 condition: all of them
}

rule persistence_fodhelper_handler {
 meta: category = "Persistence" severity = "malicious"
 strings:
   $p0 = "fodhelper.exe" nocase ascii wide
   $p1 = "DelegateExecute" nocase ascii wide
   $p2 = "ms-settings\\shell\\open\\command" nocase ascii wide
 condition: all of them
}

rule persistence_wmi_active_script_binding {
 meta: category = "Persistence" severity = "malicious"
 strings:
   $p0 = "ActiveScriptEventConsumer" nocase ascii wide
   $p1 = "__FilterToConsumerBinding" nocase ascii wide
   $p2 = "ScriptText" nocase ascii wide
 condition: all of them
}

// Iteration 4: corroborated credential theft, execution, persistence and evasion indicators.

rule credential_browser_password_store {
 meta: category = "Credentials" severity = "malicious"
 strings:
   $p0 = "Login Data" nocase ascii wide
   $p1 = "Local State" nocase ascii wide
   $p2 = "CryptUnprotectData" nocase ascii wide
   $p3 = "sqlite3_open" nocase ascii wide
 condition: all of them
}

rule credential_browser_cookie_store {
 meta: category = "Credentials" severity = "malicious"
 strings:
   $p0 = "Network\\Cookies" nocase ascii wide
   $p1 = "Local State" nocase ascii wide
   $p2 = "CryptUnprotectData" nocase ascii wide
 condition: all of them
}

rule credential_lsass_minidump_writer {
 meta: category = "Credentials" severity = "malicious"
 strings:
   $p0 = "MiniDumpWriteDump" nocase ascii wide
   $p1 = "OpenProcess" nocase ascii wide
   $p2 = "lsass.exe" nocase ascii wide
 condition: all of them
}

rule evasion_amsi_copy_patch {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "AmsiScanBuffer" nocase ascii wide
   $p1 = "VirtualProtect" nocase ascii wide
   $p2 = "Marshal]::Copy" nocase ascii wide
 condition: all of them
}

rule evasion_etw_copy_patch {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "EtwEventWrite" nocase ascii wide
   $p1 = "VirtualProtect" nocase ascii wide
   $p2 = "Marshal]::Copy" nocase ascii wide
 condition: all of them
}

rule uac_computerdefaults_delegateexecute {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "computerdefaults.exe" nocase ascii wide
   $p1 = "DelegateExecute" nocase ascii wide
   $p2 = "ms-settings\\shell\\open\\command" nocase ascii wide
 condition: all of them
}

rule uac_eventvwr_delegateexecute {
 meta: category = "Evasion" severity = "malicious"
 strings:
   $p0 = "eventvwr.exe" nocase ascii wide
   $p1 = "DelegateExecute" nocase ascii wide
   $p2 = "mscfile\\shell\\open\\command" nocase ascii wide
 condition: all of them
}

rule reverse_shell_bash_tcp {
 meta: category = "ReverseShell" severity = "malicious"
 strings:
   $p0 = "bash -i" nocase ascii wide
   $p1 = "/dev/tcp/" nocase ascii wide
   $p2 = "0>&1" nocase ascii wide
 condition: all of them
}

rule reverse_shell_python_socket {
 meta: category = "ReverseShell" severity = "malicious"
 strings:
   $p0 = "socket.socket" nocase ascii wide
   $p1 = "connect(" nocase ascii wide
   $p2 = "dup2(" nocase ascii wide
   $p3 = "pty.spawn" nocase ascii wide
 condition: all of them
}

rule webshell_aspx_command_output {
 meta: category = "Webshell" severity = "malicious"
 strings:
   $p0 = "ProcessStartInfo" nocase ascii wide
   $p1 = "Request[\"cmd\"]" nocase ascii wide
   $p2 = "RedirectStandardOutput" nocase ascii wide
   $p3 = "Process.Start" nocase ascii wide
 condition: all of them
}

rule webshell_php_proc_open_post {
 meta: category = "Webshell" severity = "malicious"
 strings:
   $p0 = "proc_open(" nocase ascii wide
   $p1 = "$_POST" nocase ascii wide
   $p2 = "stream_get_contents(" nocase ascii wide
 condition: all of them
}

rule macro_xlm_exec_register_autoopen {
 meta: category = "Macro" severity = "malicious"
 strings:
   $p0 = "=EXEC(" nocase ascii wide
   $p1 = "=REGISTER(" nocase ascii wide
   $p2 = "Auto_Open" nocase ascii wide
 condition: all of them
}

rule cryptominer_xmrig_stratum {
 meta: category = "Cryptominer" severity = "suspicious"
 strings:
   $p0 = "xmrig" nocase ascii wide
   $p1 = "stratum+tcp://" nocase ascii wide
   $p2 = "randomx" nocase ascii wide
 condition: all of them
}

rule dropper_msiexec_remote_package {
 meta: category = "Dropper" severity = "suspicious"
 strings:
   $p0 = "msiexec" nocase ascii wide
   $p1 = "http://" nocase ascii wide
   $p2 = "/i" nocase ascii wide
   $p3 = "/quiet" nocase ascii wide
 condition: all of them
}

rule dropper_powershell_download_file_execute {
 meta: category = "Dropper" severity = "malicious"
 strings:
   $p0 = "Net.WebClient" nocase ascii wide
   $p1 = "DownloadFile(" nocase ascii wide
   $p2 = "$env:TEMP" nocase ascii wide
   $p3 = "Start-Process" nocase ascii wide
 condition: all of them
}

rule persistence_linux_ssh_key_install {
 meta: category = "Persistence" severity = "suspicious"
 strings:
   $p0 = ".ssh/authorized_keys" nocase ascii wide
   $p1 = "ssh-rsa" nocase ascii wide
   $p2 = "chmod 600" nocase ascii wide
 condition: all of them
}

rule dropper_html_blob_download {
 meta: category = "Dropper" severity = "suspicious"
 strings:
   $p0 = "atob(" nocase ascii wide
   $p1 = "URL.createObjectURL" nocase ascii wide
   $p2 = "application/octet-stream" nocase ascii wide
   $p3 = "a.download" nocase ascii wide
 condition: all of them
}

rule evasion_linux_history_wipe {
 meta: category = "Evasion" severity = "suspicious"
 strings:
   $p0 = "HISTFILE=/dev/null" nocase ascii wide
   $p1 = "history -c" nocase ascii wide
   $p2 = "unset HISTFILE" nocase ascii wide
 condition: all of them
}
