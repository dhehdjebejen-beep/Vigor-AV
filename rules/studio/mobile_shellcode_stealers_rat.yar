// Additional focused coverage for mobile payloads, x64 stubs, stealers, and RAT behavior.
// Rules require corroborating static indicators and are triage signals only.

rule vigor_dex_dynamic_loader_pair : android_dex android attack_t1407 {
    meta:
        category = "android_dex"
        severity = "suspicious"
        false_positive_guardrail = "Legitimate plug-in systems can load classes dynamically; review the source and destination of loaded code."
    strings:
        $loader = "dalvik/system/DexClassLoader" ascii nocase
        $load = "loadClass" ascii nocase
    condition:
        $loader and $load
}

rule vigor_android_accessibility_sms_pair : android_dex android attack_t1453 {
    meta:
        category = "android_dex"
        severity = "malicious"
        false_positive_guardrail = "Accessibility and messaging applications can use both APIs; verify user-visible purpose and permission declarations."
    strings:
        $accessibility = "AccessibilityService" ascii nocase
        $sms = "sendTextMessage" ascii nocase
    condition:
        $accessibility and $sms
}

rule vigor_android_admin_overlay_pair : android_dex android attack_t1626_001 {
    meta:
        category = "android_dex"
        severity = "suspicious"
        false_positive_guardrail = "Device administration and overlay permissions have legitimate uses; verify the application role and consent flow."
    strings:
        $admin = "DeviceAdminReceiver" ascii nocase
        $overlay = "SYSTEM_ALERT_WINDOW" ascii nocase
    condition:
        $admin and $overlay
}

rule vigor_x64_syscall_context_stub : x64_shellcode windows attack_t1055 {
    meta:
        category = "x64_shellcode"
        severity = "suspicious"
        false_positive_guardrail = "Native runtime and security software may contain syscall stubs; review executable-section context."
    strings:
        $syscall = { 4C 8B D1 B8 ?? ?? ?? ?? 0F 05 C3 }
        $teb = { 65 48 8B 04 25 60 00 00 00 }
    condition:
        all of them
}

rule vigor_x64_peb_loader_stub : x64_shellcode windows attack_t1106 {
    meta:
        category = "x64_shellcode"
        severity = "suspicious"
        false_positive_guardrail = "Low-level loaders can inspect the process environment; correlate with executable-section and control-flow evidence."
    strings:
        $peb = { 65 48 8B 04 25 60 00 00 00 }
        $loader = { 48 8B 40 18 48 8B 70 10 }
    condition:
        all of them
}

rule vigor_browser_password_store_access : stealer windows attack_t1555_003 {
    meta:
        category = "stealer"
        severity = "suspicious"
        false_positive_guardrail = "Browser password managers and migration tools access these stores; verify process provenance and data handling."
    strings:
        $store = "Login Data" ascii nocase
        $decrypt = "CryptUnprotectData" ascii nocase
    condition:
        $store and $decrypt
}

rule vigor_browser_cookie_store_access : stealer cross_platform attack_t1539 {
    meta:
        category = "stealer"
        severity = "suspicious"
        false_positive_guardrail = "Browser backup and migration utilities can inspect cookie databases; check for collection or transfer behavior."
    strings:
        $store = "Cookies" ascii nocase
        $database = "SQLite format 3" ascii nocase
        $profile = "User Data" ascii nocase
    condition:
        all of them
}

rule vigor_wallet_file_collection_pair : stealer cross_platform attack_t1005 {
    meta:
        category = "stealer"
        severity = "suspicious"
        false_positive_guardrail = "Wallet management and backup tools can access wallet files; inspect collection scope and network behavior."
    strings:
        $wallet = "wallet.dat" ascii nocase
        $archive = "CreateArchive" ascii nocase
    condition:
        $wallet and $archive
}

rule vigor_remote_control_keyboard_capture_pair : rat windows attack_t1056_001 {
    meta:
        category = "rat"
        severity = "suspicious"
        false_positive_guardrail = "Remote support and accessibility tools can monitor input; verify authorization and user consent."
    strings:
        $keyboard = "GetAsyncKeyState" ascii nocase
        $network = "WSAStartup" ascii nocase
    condition:
        $keyboard and $network
}

rule vigor_remote_control_desktop_capture_pair : rat windows attack_t1113 {
    meta:
        category = "rat"
        severity = "suspicious"
        false_positive_guardrail = "Screen-sharing software may capture desktops; verify the application is expected and user-visible."
    strings:
        $desktop = "GetDesktopWindow" ascii nocase
        $capture = "BitBlt" ascii nocase
        $network = "WSAStartup" ascii nocase
    condition:
        all of them
}
