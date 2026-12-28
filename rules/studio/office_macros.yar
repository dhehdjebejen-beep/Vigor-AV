// Phase 2.2 format-anchored indicators; review contextual guardrails.

rule vigor_office_autoopen_shell_dispatch : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates macro auto-entry with a Windows shell object and dispatch method."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Inspect the signed VBA project and shell arguments; approved automation can dispatch trusted helpers."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "AutoOpen" ascii wide nocase
        $signal_1 = "WScript.Shell" ascii wide nocase
        $signal_2 = ".Exec" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_document_open_wmi_process : office_macros windows attack_t1047 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates document-open VBA with WMI process creation."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1047"
        false_positive_guardrail = "Verify macro provenance and the WMI command; inventory macros that only query processes should remain clean."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Document_Open" ascii wide nocase
        $signal_1 = "Win32_Process" ascii wide nocase
        $signal_2 = ".Create" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_workbook_download_shell : office_macros windows attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates workbook auto-entry with URL-to-file retrieval and shell dispatch."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1105"
        false_positive_guardrail = "Review the download source and launched file; signed workbook deployment workflows may use these APIs."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Workbook_Open" ascii wide nocase
        $signal_1 = "URLDownloadToFile" ascii wide nocase
        $signal_2 = "Shell(" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_autoclose_shell_execute : office_macros windows attack_t1059_005 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a close-event macro with shell automation and execution."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1059.005"
        false_positive_guardrail = "Review the close-event handler and target; authorized document tools may launch approved applications."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Auto_Close" ascii wide nocase
        $signal_1 = "Shell.Application" ascii wide nocase
        $signal_2 = "ShellExecute" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_document_memory_copy : office_macros windows attack_t1055 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates document auto-entry with memory allocation and copying APIs."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1055"
        false_positive_guardrail = "Inspect API arguments and subsequent control flow; native interoperability macros can allocate buffers legitimately."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Document_Open" ascii wide nocase
        $signal_1 = "VirtualAlloc" ascii wide nocase
        $signal_2 = "RtlMoveMemory" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_autoopen_latebound_shell : office_macros windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates auto-entry with late-bound invocation and a shell automation object."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1027"
        false_positive_guardrail = "Resolve the late-bound member and target; enterprise VBA frameworks may use dynamic COM dispatch."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Auto_Open" ascii wide nocase
        $signal_1 = "CallByName" ascii wide nocase
        $signal_2 = "WScript.Shell" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_workbook_vbom_registry : office_macros windows attack_t1112 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates workbook auto-entry with registry access to VBA project trust."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1112"
        false_positive_guardrail = "Verify the registry value and change approval; developer workbooks may document project-access settings."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Workbook_Open" ascii wide nocase
        $signal_1 = "AccessVBOM" ascii wide nocase
        $signal_2 = "RegWrite" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_document_vba_insertion : office_macros windows attack_t1137 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates document auto-entry with programmatic VBA component code insertion."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1137"
        false_positive_guardrail = "Review the inserted source and signature; approved document generators can modify VBA projects."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "Document_Open" ascii wide nocase
        $signal_1 = "VBProject.VBComponents" ascii wide nocase
        $signal_2 = "CodeModule.AddFromString" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_autoopen_xlm_character_decode : office_macros windows attack_t1027 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates automatic VBA entry with character reconstruction and XLM dispatch."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1027"
        false_positive_guardrail = "Inspect the reconstructed expression; legacy spreadsheet automation may invoke approved XLM functions."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "vbaProject.bin" ascii
        $vba_header = "Attribute VB_Name = " ascii nocase
        $signal_0 = "AutoOpen" ascii wide nocase
        $signal_1 = "ChrW(" ascii wide nocase
        $signal_2 = "ExecuteExcel4Macro" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $vba_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_ddeauto_command_start : office_macros windows attack_t1559_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document DDE auto-update field with command-interpreter dispatch."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1559.002"
        false_positive_guardrail = "Resolve actual field instructions and prompts; quoted examples and approved DDE links require contextual review."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "word/document.xml" ascii
        $rtf_header = { 7B 5C 72 74 66 }
        $signal_0 = "DDEAUTO" ascii wide nocase
        $signal_1 = "cmd.exe" ascii wide nocase
        $signal_2 = " /c " ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $rtf_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_ddeauto_script_host : office_macros windows attack_t1559_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DDE automatic field with a Windows VBScript host target."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1559.002"
        false_positive_guardrail = "Inspect field linkage and the script origin; documentation can quote these strings without an active field."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "word/document.xml" ascii
        $rtf_header = { 7B 5C 72 74 66 }
        $signal_0 = "DDEAUTO" ascii wide nocase
        $signal_1 = "wscript.exe" ascii wide nocase
        $signal_2 = ".vbs" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $rtf_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_ddeauto_url_handler : office_macros windows attack_t1559_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates DDE automatic update with the Windows URL library handler."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1559.002"
        false_positive_guardrail = "Review the field target and resolved URI; legacy document links may legitimately invoke approved handlers."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "word/document.xml" ascii
        $rtf_header = { 7B 5C 72 74 66 }
        $signal_0 = "DDEAUTO" ascii wide nocase
        $signal_1 = "rundll32.exe" ascii wide nocase
        $signal_2 = "url.dll,FileProtocolHandler" ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $rtf_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_dde_excel_command : office_macros windows attack_t1559_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an Excel DDE formula marker with command-interpreter arguments."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1559.002"
        false_positive_guardrail = "Parse the actual cell formula and target; inert formula examples and trusted integration sheets need review."
    strings:
        $ole_header = { D0 CF 11 E0 A1 B1 1A E1 }
        $zip_header = { 50 4B 03 04 }
        $content_types = "[Content_Types].xml" ascii
        $office_member = "word/document.xml" ascii
        $rtf_header = { 7B 5C 72 74 66 }
        $signal_0 = "DDE(" ascii wide nocase
        $signal_1 = "cmd.exe" ascii wide nocase
        $signal_2 = " /c " ascii wide nocase
    condition:
        ($ole_header at 0 or ($zip_header at 0 and $content_types and $office_member) or $rtf_header at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_lnk_hidden_network_shell : office_macros windows attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Shell Link with hidden PowerShell and an HTTPS reference."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Inspect the parsed shortcut target and network arguments; managed deployment links may invoke trusted scripts."
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $signal_0 = "powershell.exe" ascii wide nocase
        $signal_1 = "-WindowStyle Hidden" ascii wide nocase
        $signal_2 = "https://" ascii wide nocase
    condition:
        $lnk_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_lnk_minimized_script_command : office_macros windows attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Shell Link with minimized command dispatch and a JavaScript target."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Parse the link arguments and verify the script signer; approved support shortcuts can launch script tools."
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $signal_0 = "cmd.exe" ascii wide nocase
        $signal_1 = "/c start /min" ascii wide nocase
        $signal_2 = ".js\"" ascii wide nocase
    condition:
        $lnk_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_lnk_roaming_hta : office_macros windows attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Shell Link with an HTA host and a user-roaming target path."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Verify the target file and origin; sanctioned legacy HTA shortcuts can use per-user application directories."
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $signal_0 = "mshta.exe" ascii wide nocase
        $signal_1 = ".hta" ascii wide nocase
        $signal_2 = "\\AppData\\Roaming\\" ascii wide nocase
    condition:
        $lnk_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_lnk_roaming_library : office_macros windows attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Shell Link with a DLL entry-point target in a roaming profile."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Inspect the DLL signature and exported entry point; legitimate per-user utilities can expose shortcut actions."
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $signal_0 = "rundll32.exe" ascii wide nocase
        $signal_1 = ".dll," ascii wide nocase
        $signal_2 = "\\AppData\\Roaming\\" ascii wide nocase
    condition:
        $lnk_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_office_lnk_silent_vbscript : office_macros windows attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Shell Link with batch-mode VBScript dispatch."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "office_macros"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Review the parsed script target and publisher; managed administrative shortcuts can run scripts without UI."
    strings:
        $lnk_header = { 4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00 00 00 00 46 }
        $signal_0 = "wscript.exe" ascii wide nocase
        $signal_1 = "//B " ascii wide nocase
        $signal_2 = ".vbs" ascii wide nocase
    condition:
        $lnk_header at 0 and $signal_0 and $signal_1 and $signal_2
}
