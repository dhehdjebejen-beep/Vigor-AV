// Phase 2.2 format-anchored indicators; review contextual guardrails.

rule vigor_android_dex_base64_loader : android_dex android attack_t1407 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DEX class loader with Base64 capability and class resolution."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1407"
        false_positive_guardrail = "Trace decoded data and class-loading targets; plugin frameworks and protected applications can share these APIs."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Ldalvik/system/DexClassLoader;" ascii nocase
        $signal_1 = "Landroid/util/Base64;" ascii nocase
        $signal_2 = "loadClass" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_dex_memory_cipher_loader : android_dex android attack_t1407 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates in-memory DEX loading with cryptographic finalization APIs."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1407"
        false_positive_guardrail = "Inspect buffer provenance and decrypted code; licensed application protectors may load encrypted modules."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Ldalvik/system/InMemoryDexClassLoader;" ascii nocase
        $signal_1 = "Ljavax/crypto/Cipher;" ascii nocase
        $signal_2 = "doFinal" ascii nocase
        $signal_3 = "loadClass" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2 and $signal_3
}

rule vigor_android_dex_remote_dexfile : android_dex android attack_t1407 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates explicit DEX loading with an HTTPS resource reference."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1407"
        false_positive_guardrail = "Validate the loaded file and endpoint signatures; approved dynamic feature loaders can use remote resources."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Ldalvik/system/DexFile;" ascii nocase
        $signal_1 = "loadDex" ascii nocase
        $signal_2 = "https://" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_dex_writable_path_loader : android_dex android attack_t1407 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates path class loading with writable-file changes and a staging directory."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1407"
        false_positive_guardrail = "Inspect file permissions and loader provenance; authorized development or instrumentation tools may match."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Ldalvik/system/PathClassLoader;" ascii nocase
        $signal_1 = "setWritable" ascii nocase
        $signal_2 = "/data/local/tmp/" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_accessibility_hide_component : android_dex android attack_t1453 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates accessibility global actions with application-component visibility changes."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1453"
        false_positive_guardrail = "Verify accessibility consent and component transitions; assistive launchers may legitimately use these methods."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/accessibilityservice/AccessibilityService;" ascii nocase
        $signal_1 = "performGlobalAction" ascii nocase
        $signal_2 = "setComponentEnabledSetting" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_accessibility_text_injection : android_dex android attack_t1453 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates accessibility window traversal with a text-injection action marker."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1453"
        false_positive_guardrail = "Inspect the targeted UI and user consent; authorized accessibility tools can fill fields on behalf of users."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/accessibilityservice/AccessibilityService;" ascii nocase
        $signal_1 = "getRootInActiveWindow" ascii nocase
        $signal_2 = "ACTION_SET_TEXT" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_accessibility_settings_gesture : android_dex android attack_t1453 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates accessibility gesture dispatch with a system security-settings target."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1453"
        false_positive_guardrail = "Review user initiation and gesture targets; approved assistive setup flows can open security settings."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/accessibilityservice/AccessibilityService;" ascii nocase
        $signal_1 = "dispatchGesture" ascii nocase
        $signal_2 = "android.settings.SECURITY_SETTINGS" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_accessibility_text_network : android_dex android attack_t1417 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates accessibility text access with an HTTP connection capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1417"
        false_positive_guardrail = "Trace actual data flow and consent; network-enabled accessibility services can be legitimate."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/accessibilityservice/AccessibilityService;" ascii nocase
        $signal_1 = "getText" ascii nocase
        $signal_2 = "Ljava/net/HttpURLConnection;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_sms_provider_network : android_dex android attack_t1636_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an SMS content-provider reference with column access and HTTP capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1636.004"
        false_positive_guardrail = "Review permissions, queried columns, and destinations; approved SMS backup applications may match."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "content://sms" ascii nocase
        $signal_1 = "Ljava/net/HttpURLConnection;" ascii nocase
        $signal_2 = "getColumnIndex" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_sms_broadcast_suppression : android_dex android attack_t1636_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates SMS broadcast reception and PDU parsing with broadcast suppression."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1636.004"
        false_positive_guardrail = "Check OS version, receiver priority, and default-SMS role; legacy messaging applications may use these APIs."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "android.provider.Telephony.SMS_RECEIVED" ascii nocase
        $signal_1 = "abortBroadcast" ascii nocase
        $signal_2 = "createFromPdu" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_notification_http_collection : android_dex android attack_t1517 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates notification-listener enumeration with an HTTP connection capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1517"
        false_positive_guardrail = "Inspect notification-access consent and transmitted fields; approved notification-sync clients may match."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/service/notification/NotificationListenerService;" ascii nocase
        $signal_1 = "getActiveNotifications" ascii nocase
        $signal_2 = "Ljava/net/HttpURLConnection;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_notification_mass_cancel : android_dex android attack_t1517 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates notification content access with mass notification cancellation."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1517"
        false_positive_guardrail = "Review cancellation triggers and consent; notification-management tools can legitimately clear alerts."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/service/notification/NotificationListenerService;" ascii nocase
        $signal_1 = "cancelAllNotifications" ascii nocase
        $signal_2 = "getNotification" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_notification_socket_collection : android_dex android attack_t1517 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates notification-listener text handling with a raw network socket capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1517"
        false_positive_guardrail = "Trace socket payloads and listener callbacks; approved companion-device clients can forward notifications."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/service/notification/NotificationListenerService;" ascii nocase
        $signal_1 = "android.text" ascii nocase
        $signal_2 = "Ljava/net/Socket;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_contacts_http_collection : android_dex android attack_t1636_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates contact-provider access with column reads and an HTTP capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1636.003"
        false_positive_guardrail = "Review the accessed fields and destination; approved address-book synchronization can use these APIs."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "content://com.android.contacts" ascii nocase
        $signal_1 = "getColumnIndex" ascii nocase
        $signal_2 = "Ljava/net/HttpURLConnection;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_calllog_socket_collection : android_dex android attack_t1636_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates call-log provider access with column reads and a raw network capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1636.002"
        false_positive_guardrail = "Check permissions, consent, and network payloads; authorized call-history backup applications may match."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "content://call_log/calls" ascii nocase
        $signal_1 = "getColumnIndex" ascii nocase
        $signal_2 = "Ljava/net/Socket;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_audio_http_collection : android_dex android attack_t1429 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates audio recording setup with an HTTP connection capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1429"
        false_positive_guardrail = "Inspect recording indicators, consent, and uploaded data; voice-messaging applications can share these APIs."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/media/MediaRecorder;" ascii nocase
        $signal_1 = "setAudioSource" ascii nocase
        $signal_2 = "Ljava/net/HttpURLConnection;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_camera_http_collection : android_dex android attack_t1512 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates camera capture with an HTTP connection capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1512"
        false_positive_guardrail = "Verify foreground capture and user consent; camera and messaging applications routinely upload authorized images."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/hardware/Camera;" ascii nocase
        $signal_1 = "takePicture" ascii nocase
        $signal_2 = "Ljava/net/HttpURLConnection;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_android_projection_socket_collection : android_dex android attack_t1513 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates screen-projection display creation with a raw network capability."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "android_dex"
        mitre_attack = "T1513"
        false_positive_guardrail = "Review projection consent and socket data flow; approved remote-support and casting applications may match."
    strings:
        $dex_035 = { 64 65 78 0A 30 33 35 00 }
        $dex_037 = { 64 65 78 0A 30 33 37 00 }
        $dex_038 = { 64 65 78 0A 30 33 38 00 }
        $dex_039 = { 64 65 78 0A 30 33 39 00 }
        $dex_040 = { 64 65 78 0A 30 34 30 00 }
        $dex_041 = { 64 65 78 0A 30 34 31 00 }
        $zip_header = { 50 4B 03 04 }
        $manifest = "AndroidManifest.xml" ascii
        $dex_member = "classes.dex" ascii
        $signal_0 = "Landroid/media/projection/MediaProjection;" ascii nocase
        $signal_1 = "createVirtualDisplay" ascii nocase
        $signal_2 = "Ljava/net/Socket;" ascii nocase
    condition:
        ($dex_035 at 0 or $dex_037 at 0 or $dex_038 at 0 or $dex_039 at 0 or $dex_040 at 0 or $dex_041 at 0 or ($zip_header at 0 and $manifest and $dex_member and ($dex_035 or $dex_037 or $dex_038 or $dex_039 or $dex_040 or $dex_041))) and $signal_0 and $signal_1 and $signal_2
}
