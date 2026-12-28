// Phase 2.2 format-anchored indicators; review contextual guardrails.

rule vigor_email_html_remote_password_form : email_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email password input with an HTTPS form destination."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Review the actual form destination and sender; enrollment notices and quoted training forms may match."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "type=\"password\"" ascii nocase
        $signal_2 = "action=\"https://" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_html_password_beacon : email_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email password input with a browser beacon API."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Inspect event handlers and recipient domains; static co-occurrence does not establish credential transmission."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "type=\"password\"" ascii nocase
        $signal_2 = "navigator.sendBeacon" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_html_password_fetch : email_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email password input with scripted network retrieval."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Review request bodies and destinations; quoted web examples and security training may contain these APIs."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "type=\"password\"" ascii nocase
        $signal_2 = "fetch(" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_html_password_mailto : email_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email password form with an email submission destination."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Verify the form action and user consent; local training examples can deliberately show unsafe forms."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "type=\"password\"" ascii nocase
        $signal_2 = "action=\"mailto:" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_microsoft_userinfo_link : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a sign-in email with a Microsoft hostname in HTTPS user information."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Resolve the authority after the at sign and verify the sender; awareness training may quote deceptive links."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "href=\"https://login.microsoftonline.com@" ascii nocase
        $signal_2 = "sign in" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_google_userinfo_link : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a sign-in email with a Google hostname in HTTPS user information."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the true destination after the at sign; quoted examples are not evidence that a recipient followed a link."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "href=\"https://accounts.google.com@" ascii nocase
        $signal_2 = "sign in" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_docusign_userinfo_link : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-review lure with a signing-service hostname in user information."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Inspect the actual URL authority and document sender; sanctioned simulations can contain this pattern."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "href=\"https://www.docusign.com@" ascii nocase
        $signal_2 = "review document" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_paypal_userinfo_link : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates account verification with a payment hostname in HTTPS user information."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the true destination and sender identity; exclude approved phishing-awareness simulations."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "href=\"https://www.paypal.com@" ascii nocase
        $signal_2 = "verify account" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_remote_webdav_link : email_phishing cross_platform attack_t1187 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email file link with a WebDAV SSL authority marker."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1187"
        false_positive_guardrail = "Inspect the URI and authentication behavior; trusted intranet links can reference approved WebDAV resources."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "href=\"file://" ascii nocase
        $signal_2 = "@SSL" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_double_extension : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an email binary attachment with an invoice double-extension filename."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Inspect the decoded attachment type and sender; the filename alone does not prove executable content."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"invoice.pdf.exe\"" ascii nocase
        $signal_2 = "application/octet-stream" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_javascript_invoice : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice-named JavaScript attachment with its script MIME type."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Decode and review the attachment safely; approved code-review emails can attach JavaScript source."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"invoice.js\"" ascii nocase
        $signal_2 = "application/javascript" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_hta_invoice : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice-named HTA attachment with an application MIME marker."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Inspect the actual attachment and sender; legitimate legacy application distribution requires review."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"invoice.hta\"" ascii nocase
        $signal_2 = "application/hta" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_lnk_invoice : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice-named shortcut attachment with a Shell Link MIME marker."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Parse the shortcut target and verify its source; MIME and filename strings may be quoted in documentation."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"invoice.lnk\"" ascii nocase
        $signal_2 = "application/x-ms-shortcut" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_iso_invoice : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice-named disk-image attachment with an ISO MIME marker."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Inspect image contents and sender provenance; approved media distribution can attach disk images."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"invoice.iso\"" ascii nocase
        $signal_2 = "application/x-iso9660-image" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_attachment_html_password_lure : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a secure-message HTML attachment with an email-password lure."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the decoded HTML and submission endpoint; sanctioned security exercises may contain the same lure."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename=\"secure-message.html\"" ascii nocase
        $signal_2 = "enter your email password" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_mailbox_password_verification : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML email link with an explicit mailbox-password verification request."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the sender and resolved destination; awareness examples and quoted forwarded messages may match."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "verify your mailbox password" ascii nocase
        $signal_2 = "href=\"https://" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_qr_password_lure : email_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a QR account-verification lure with an explicit email-password request."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Decode the actual QR destination separately; static text does not prove the presence or target of an image."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Type: text/html" ascii nocase
        $signal_1 = "scan to verify your account" ascii nocase
        $signal_2 = "enter your email password" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_email_encoded_filename_executable : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an extended MIME filename parameter with a disguised executable invoice."
        date = "2026-12-03"
        version = "2.2"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Normalize the actual MIME parameters and inspect the decoded file; quoted header examples may match."
    strings:
        $mail_0 = "From:" ascii nocase
        $mail_1 = "Return-Path:" ascii nocase
        $mail_2 = "Received:" ascii nocase
        $mail_3 = "MIME-Version:" ascii nocase
        $signal_0 = "Content-Disposition: attachment" ascii nocase
        $signal_1 = "filename*=utf-8''invoice.pdf.exe" ascii nocase
        $signal_2 = "application/octet-stream" ascii nocase
    condition:
        ($mail_0 at 0 or $mail_1 at 0 or $mail_2 at 0 or $mail_3 at 0) and $signal_0 and $signal_1 and $signal_2
}
