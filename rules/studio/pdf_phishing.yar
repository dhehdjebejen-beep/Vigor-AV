// Format-anchored portable rules; review contextual guardrails.

rule vigor_pdf_form_remote_password : pdf_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a password field with remote HTTPS form submission."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Verify the form destination and document publisher; approved credential-enrollment forms require review."
    strings:
        $signal_0 = "/SubmitForm" ascii nocase
        $signal_1 = "/F (https://" ascii nocase
        $signal_2 = "(password)" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_script_credential_submission : pdf_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates scripted form submission with username and password field access."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Review the submission target and field handling; static co-occurrence does not establish data flow."
    strings:
        $signal_0 = "this.submitForm" ascii nocase
        $signal_1 = "getField(\"username\")" ascii nocase
        $signal_2 = "getField(\"password\")" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_script_password_url : pdf_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates password-field access with URL launch and credential query data."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Inspect the constructed destination and consent; exclude approved local form diagnostics."
    strings:
        $signal_0 = "app.launchURL" ascii nocase
        $signal_1 = "getField(\"password\")" ascii nocase
        $signal_2 = "?password=" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_microsoft_userinfo_link : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Finds a link using a Microsoft sign-in hostname as HTTPS user information."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Resolve the actual authority after the at sign; training documents can quote deceptive links."
    strings:
        $signal_0 = "/Subtype /Link" ascii nocase
        $signal_1 = "/URI" ascii nocase
        $signal_2 = "https://login.microsoftonline.com@" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_google_userinfo_link : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Finds a link using a Google account hostname as HTTPS user information."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the authority following the at sign and exclude approved awareness-training material."
    strings:
        $signal_0 = "/Subtype /Link" ascii nocase
        $signal_1 = "/URI" ascii nocase
        $signal_2 = "https://accounts.google.com@" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_docusign_userinfo_link : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Finds a link disguising its authority with a document-signing hostname."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the true link authority and sender; quoted examples may occur in security training."
    strings:
        $signal_0 = "/Subtype /Link" ascii nocase
        $signal_1 = "/URI" ascii nocase
        $signal_2 = "https://www.docusign.com@" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_launch_unc_program : pdf_phishing cross_platform attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Windows launch action with an executable on a UNC path."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Confirm that the launch target is not an approved intranet application; inspect document provenance."
    strings:
        $signal_0 = "/Launch" ascii nocase
        $signal_1 = "/F (\\\\" ascii nocase
        $signal_2 = ".exe)" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_launch_vbscript_host : pdf_phishing cross_platform attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF launch action with the Windows script host and a VBScript target."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Review the attachment and launch arguments; enterprise automation documents may be dual use."
    strings:
        $signal_0 = "/Launch" ascii nocase
        $signal_1 = "wscript.exe" ascii nocase
        $signal_2 = ".vbs" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_launch_command_dispatch : pdf_phishing cross_platform attack_t1059_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF launch action with command-interpreter dispatch."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1059.003"
        false_positive_guardrail = "Inspect the launch dictionary and command provenance; signed deployment documents require review."
    strings:
        $signal_0 = "/Launch" ascii nocase
        $signal_1 = "cmd.exe" ascii nocase
        $signal_2 = "/P (/c " ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_remote_gotor_executable : pdf_phishing cross_platform attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates remote-document navigation with an HTTPS executable target."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Check the referenced file type and URI; quoted object dictionaries are not active actions."
    strings:
        $signal_0 = "/GoToR" ascii nocase
        $signal_1 = "/F (https://" ascii nocase
        $signal_2 = ".exe)" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_embedded_script_launch : pdf_phishing cross_platform attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an embedded attachment with a launch action and JavaScript filename."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Inspect the embedded file and actual launch linkage; byte co-occurrence does not resolve PDF references."
    strings:
        $signal_0 = "/EmbeddedFile" ascii nocase
        $signal_1 = "/Launch" ascii nocase
        $signal_2 = ".js)" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_uri_webdav_authentication : pdf_phishing cross_platform attack_t1187 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a link with a file URI and a WebDAV SSL authority marker."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1187"
        false_positive_guardrail = "Validate whether the link requests remote authentication and whether the share is approved."
    strings:
        $signal_0 = "/Subtype /Link" ascii nocase
        $signal_1 = "file://" ascii nocase
        $signal_2 = "@SSL" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_submit_password_export : pdf_phishing cross_platform attack_t1056_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates form submission, password field flags, and an external HTTP destination."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1056.003"
        false_positive_guardrail = "Inspect the password field and target; field flags and actions may belong to separate PDF objects."
    strings:
        $signal_0 = "/SubmitForm" ascii nocase
        $signal_1 = "/Ff 8192" ascii nocase
        $signal_2 = "/F (http://" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_mailbox_password_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTTPS action with an explicit mailbox-password verification lure."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Exclude awareness examples and verify sender identity and the actual destination."
    strings:
        $signal_0 = "/URI (https://" ascii nocase
        $signal_1 = "verify your mailbox password" ascii nocase
        $signal_2 = "/Subtype /Link" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_document_password_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTTPS action with a request for an email password to view a document."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the rendered document and URL; security training may intentionally contain this lure."
    strings:
        $signal_0 = "/URI (https://" ascii nocase
        $signal_1 = "enter your email password to view" ascii nocase
        $signal_2 = "/Subtype /Link" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_qr_password_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an image and QR sign-in lure with a request for an email password."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the rendered QR destination; static text cannot decode or attribute the image."
    strings:
        $signal_0 = "/Subtype /Image" ascii nocase
        $signal_1 = "scan to verify your account" ascii nocase
        $signal_2 = "enter your email password" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_auto_attachment_export : pdf_phishing cross_platform attack_t1204_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an automatic script action with exporting and launching an attachment."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1204.002"
        false_positive_guardrail = "Verify attachment type and consent; trusted interactive forms may export approved files."
    strings:
        $signal_0 = "/OpenAction" ascii nocase
        $signal_1 = "exportDataObject" ascii nocase
        $signal_2 = "nLaunch:2" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_submit_javascript_uri : pdf_phishing cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates form submission with a JavaScript URI and a password-field reference."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Inspect action interpretation in the target viewer; quoted syntax alone is not execution."
    strings:
        $signal_0 = "/SubmitForm" ascii nocase
        $signal_1 = "/F (javascript:" ascii nocase
        $signal_2 = "(password)" ascii nocase
        $pdf_header = { 25 50 44 46 2D }
    condition:
        $pdf_header at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-eight correlated signatures; review the contextual guardrails.

rule vigor_pdf_shared_drive_password_form : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a shared-drive lure, password form, and remote credential submission."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the PDF action graph, destination domain, and sender context; approved training documents may contain similar text."
    strings:
        $signal_0 = "/Shared drive/Access required" ascii wide nocase
        $signal_1 = "/T(Password)/" ascii wide nocase
        $signal_2 = "/submit?source=drive-review" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_secure_message_reauth : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a secure-message reauthentication lure with a password field and form action."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Inspect the visible link target and PDF form action; internal secure-message notices can be legitimate."
    strings:
        $signal_0 = "Secure message has expired" ascii wide nocase
        $signal_1 = "/T(Work email)/" ascii wide nocase
        $signal_2 = "/reauth?message=secure-note" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_invoice_qr_signin : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice QR sign-in prompt with a password field and encoded submission marker."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the QR destination, issuer, and form action; invoice-processing workflows may use QR codes."
    strings:
        $signal_0 = "Invoice available by QR sign-in" ascii wide nocase
        $signal_1 = "/T(Account password)/" ascii wide nocase
        $signal_2 = "/collect?channel=invoice-qr" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_electronic_signature_voice_pin : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs an electronic-signature lure with a voice-verification PIN form and remote action."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate the signature provider and action URI; accessibility and identity workflows can request verification."
    strings:
        $signal_0 = "Signature packet pending verification" ascii wide nocase
        $signal_1 = "/T(Voice PIN)/" ascii wide nocase
        $signal_2 = "/verify?packet=signature-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_payroll_portal_password_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a payroll review lure with an employee password field and submission route."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the payroll portal host and form target with the organization; routine payroll PDFs may mention review."
    strings:
        $signal_0 = "Payroll statement requires review" ascii wide nocase
        $signal_1 = "/T(Employee password)/" ascii wide nocase
        $signal_2 = "/review?document=payroll-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_cloud_document_access_code : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a cloud-document access-code lure with a passcode form and remote callback."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check whether the PDF contains an actual form action and verify its domain; cloud share notices are common."
    strings:
        $signal_0 = "Cloud document access code" ascii wide nocase
        $signal_1 = "/T(One-time passcode)/" ascii wide nocase
        $signal_2 = "/access?document=shared-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tax_refund_identity_check : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tax-refund identity prompt with a taxpayer password field and form callback."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the source agency, form action, and link domain; tax documents can contain identity-verification language."
    strings:
        $signal_0 = "Refund status identity check" ascii wide nocase
        $signal_1 = "/T(Tax account password)/" ascii wide nocase
        $signal_2 = "/status?case=refund-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_parcel_delivery_account_unlock : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a parcel-delivery account-unlock lure with a password field and remote submission."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Inspect the delivery brand claims and action URI; shipping notices often include account links."
    strings:
        $signal_0 = "Delivery record needs account unlock" ascii wide nocase
        $signal_1 = "/T(Portal password)/" ascii wide nocase
        $signal_2 = "/unlock?notice=delivery-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_meeting_recording_viewer_login : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a meeting-recording lure with a viewer password prompt and form route."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the meeting service and linked viewer host; legitimate recording shares may require sign-in."
    strings:
        $signal_0 = "Meeting recording ready to view" ascii wide nocase
        $signal_1 = "/T(Meeting password)/" ascii wide nocase
        $signal_2 = "/view?recording=team-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_benefits_enrollment_reconfirm : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a benefits-enrollment reconfirmation lure with a credential field and submission route."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the enrollment provider and destination; benefits documents can legitimately prompt employees to sign in."
    strings:
        $signal_0 = "Benefits enrollment reconfirmation" ascii wide nocase
        $signal_1 = "/T(Employee sign-in)/" ascii wide nocase
        $signal_2 = "/confirm?period=enrollment-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_project_board_guest_invite : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a project-board guest invitation with a password field and external form action."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the inviting user and board domain; collaborative project invitations are common."
    strings:
        $signal_0 = "Project board guest invitation" ascii wide nocase
        $signal_1 = "/T(Guest account password)/" ascii wide nocase
        $signal_2 = "/join?board=project-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_document_review_shared_login : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a document-review lure with a shared-login field and remote review endpoint."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review link destination and sender identity; shared-review documents can be legitimate business workflows."
    strings:
        $signal_0 = "Document review requested" ascii wide nocase
        $signal_1 = "/T(Shared account password)/" ascii wide nocase
        $signal_2 = "/open?review=document-copy" ascii wide nocase
        $format = { 25 50 44 46 2D }
    condition:
        $format at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-nine correlated signatures; review the contextual guardrails.

rule vigor_pdf_quarantined_mail_password_release : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a quarantined-mail release lure with a password form and submission action."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the mail gateway and submission destination; approved awareness exercises may reproduce this form. Raw byte co-occurrence does not establish an active PDF action graph."
    strings:
        $signal_0 = "Sign in to release quarantined messages" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_voicemail_password_playback : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates voicemail playback reauthentication with a password form and submission action."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the voicemail provider, sender, and submission destination; training material can quote this lure. PDF object reachability and credential submission require separate investigation."
    strings:
        $signal_0 = "Enter your email password to play voicemail" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_fax_password_download : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a fax-download password lure with a password field and submission action."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the fax service and form destination with the recipient; legitimate fax notices exist. Inspect the object graph before treating matching bytes as an executable action."
    strings:
        $signal_0 = "Verify mailbox password to download fax" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_mfa_backup_code_submission : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an MFA recovery-code lure, named recovery field, and form submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the identity provider and destination; recovery documentation and simulations can contain this language. A visible form name alone does not demonstrate credential collection."
    strings:
        $signal_0 = "Provide your MFA backup code to continue" ascii wide nocase
        $signal_1 = "/T (Recovery code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_qr_device_approval_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a device-approval QR lure with a device-login URI and credential forwarding parameter."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Decode the QR and inspect the redirect destination and requested device scope; device authorization is also a legitimate workflow. Raw URI bytes do not prove navigation."
    strings:
        $signal_0 = "Scan to approve the new device" ascii wide nocase
        $signal_1 = "/S /URI" ascii wide nocase
        $signal_2 = "device-login?redirect_uri=" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_salary_adjustment_password_lure : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a salary-adjustment password lure with password-field and submission structures."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the HR sender and form destination against the payroll provider; awareness tests may quote this request. Confirm object reachability and recipient context."
    strings:
        $signal_0 = "Confirm your work password to view salary adjustment" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_vendor_bank_change_signin : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a vendor-bank-change lure with a supplier password field and submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Independently verify the vendor request and submission domain; procurement portals can request authentication. Matching text does not establish business-email compromise."
    strings:
        $signal_0 = "Authenticate to approve vendor bank changes" ascii wide nocase
        $signal_1 = "/T (Supplier password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_expiring_mailbox_password_form : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a mailbox-deletion threat with a password form and submission action."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the actual identity service and action destination; security training PDFs can include the same warning. Do not infer execution from unreferenced PDF content."
    strings:
        $signal_0 = "Mailbox deletion scheduled unless password is verified" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tender_otp_collection : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tender-access OTP request with an OTP form field and submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate the tender issuer, identity provider, and submission host; legitimate document access may use OTPs. Inspect whether the visible action is reachable."
    strings:
        $signal_0 = "Enter the one-time code to unlock tender documents" ascii wide nocase
        $signal_1 = "/T (One-time code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_benefit_wallet_seed_form : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a benefit-wallet recovery lure with a seed-phrase field and form submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the benefit program and destination; wallet education and recovery documentation can quote these terms. A matching form does not establish any real secret disclosure."
    strings:
        $signal_0 = "Restore benefit wallet with your recovery phrase" ascii wide nocase
        $signal_1 = "/T (Seed phrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_remote_support_pin_form : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an unsolicited support-approval lure with a security PIN field and submission."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the support ticket, provider, and destination; approved remote-support exercises may contain similar requests. Validate the PDF action graph and user interaction separately."
    strings:
        $signal_0 = "Approve the unsolicited support session" ascii wide nocase
        $signal_1 = "/T (Security PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-ten correlated signatures; review the contextual guardrails.

rule vigor_pdf_teams_audio_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a collaboration audio lure with a password field and form submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the collaboration tenant, sender, and form destination; awareness exercises may quote this request. Visible PDF bytes do not establish a reachable submission action."
    strings:
        $signal_0 = "Verify your work password to hear the Teams audio" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_sharepoint_quota_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a storage-quota credential lure with password-field and submission structures."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the storage administrator and destination against the approved tenant; legitimate quota notices also exist. Inspect the PDF object graph before inferring credential collection."
    strings:
        $signal_0 = "Revalidate your password to restore SharePoint storage" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_zoom_recording_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a meeting-recording credential lure with a password field and form action."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the meeting organizer, recording provider, and submission domain; training documents can reproduce this wording. Co-occurrence does not demonstrate an active PDF form."
    strings:
        $signal_0 = "Use your mailbox password to unlock the Zoom recording" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_adobe_review_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-review account lure with a password field and form submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate the reviewer invitation and form host independently; approved simulations may contain this phrase. Raw structures do not prove any user supplied credentials."
    strings:
        $signal_0 = "Enter your email password to approve the Adobe review" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_okta_recovery_code_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an identity migration lure with a recovery-code field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the identity migration with the organization and inspect the submission endpoint; recovery guidance and simulations can quote these terms. No identity flow is executed."
    strings:
        $signal_0 = "Complete Okta migration with your recovery code" ascii wide nocase
        $signal_1 = "/T (Recovery code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_passkey_sync_pin_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a passkey synchronization lure with a device PIN field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the requesting application and form destination; legitimate passkey education can describe PIN prompts. A PDF field name is insufficient to establish secret disclosure."
    strings:
        $signal_0 = "Synchronize passkeys by entering your device PIN" ascii wide nocase
        $signal_1 = "/T (Device PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_customs_payment_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a customs-payment account lure with a password field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Independently verify the shipment, customs agency, and destination; anti-phishing training may quote this demand. Matching PDF comments need not be connected to any live action."
    strings:
        $signal_0 = "Confirm your email password to release the customs payment" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_health_benefits_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a health-benefit suspension lure with a password field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the benefits provider and action domain with HR; authorized awareness material can use this scenario. Inspect object reachability and recipient context separately."
    strings:
        $signal_0 = "Avoid health benefit suspension by verifying your work password" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_git_repository_sso_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a repository invitation lure with an SSO password field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the repository owner, organization identity service, and form target; onboarding examples can reproduce this wording. Co-occurrence does not establish a connected credential flow."
    strings:
        $signal_0 = "Accept the private repository invitation with your SSO password" ascii wide nocase
        $signal_1 = "/T (SSO password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tax_document_bank_pin_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tax-document banking lure with a bank PIN field and form submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the issuing authority and submission destination independently; fraud-awareness examples may quote the demand. This static indicator does not establish financial fraud or user interaction."
    strings:
        $signal_0 = "Provide your bank PIN to retrieve the tax certificate" ascii wide nocase
        $signal_1 = "/T (Bank PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_encrypted_archive_mail_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an archive-unlock mailbox lure with a password field and submission."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the archive source and form destination; controlled exercises may demonstrate this lure. The rule does not open attachments, validate encryption, or establish an active action graph."
    strings:
        $signal_0 = "Unlock the encrypted archive using your mailbox password" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-eleven correlated signatures; review the contextual guardrails.

rule vigor_pdf_esign_mailbox_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an electronic-signature mailbox-password lure with a password field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the signature provider and form destination with the sender; awareness examples may quote this request. Visible PDF structures do not establish a reachable credential submission."
    strings:
        $signal_0 = "Enter your mailbox password to countersign the agreement" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_w2_portal_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a W-2 retrieval password lure with a password field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the payroll issuer and destination independently; legitimate tax guidance and simulations may reproduce the wording. Review PDF object reachability before inferring credential collection."
    strings:
        $signal_0 = "Verify your corporate password to download the W-2" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_beneficiary_bank_otp_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a beneficiary-change banking lure with an OTP field and form submission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate the bank, requested change, and submission endpoint through an approved channel; fraud training may contain these observations. Co-occurrence does not establish a connected transaction."
    strings:
        $signal_0 = "Authorize the beneficiary change with your banking OTP" ascii wide nocase
        $signal_1 = "/T (Banking OTP)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_authenticator_seed_migration_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an authenticator migration lure with a secret-key field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the identity administrator and form host; educational documents can discuss authenticator migration. A field label does not demonstrate that a secret was disclosed or the form is active."
    strings:
        $signal_0 = "Migrate your authenticator by submitting its secret key" ascii wide nocase
        $signal_1 = "/T (Authenticator secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_vpn_reenrollment_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a VPN reenrollment credential lure with a password field and form submission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the device-management campaign and VPN provider before reviewing the destination; approved exercises may quote this request. Static PDF bytes do not establish an executed enrollment flow."
    strings:
        $signal_0 = "Reenroll your VPN device using your domain password" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_expense_reimbursement_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an expense-reimbursement credential lure with a password field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the expense administrator and form destination independently; security training may demonstrate this demand. Inspect action references before inferring a usable credential form."
    strings:
        $signal_0 = "Release your expense reimbursement with your email password" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_supplier_api_secret_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a supplier verification lure with an API-secret field and form submission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Review the supplier identity, integration owner, and submission endpoint; integration documentation may quote secret-field labels. Matching bytes do not establish actual API-key collection."
    strings:
        $signal_0 = "Verify the supplier integration by entering your API secret" ascii wide nocase
        $signal_1 = "/T (API secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_browser_sync_recovery_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a browser synchronization lure with a recovery-phrase field and submission."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the browser provider and recovery workflow outside the document; awareness material can quote this phrase. Raw field and action strings need not belong to a connected PDF object graph."
    strings:
        $signal_0 = "Recover browser sync by supplying your recovery phrase" ascii wide nocase
        $signal_1 = "/T (Sync recovery phrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_legal_hold_password_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legal-hold credential lure with a password field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate the legal notice and requesting organization independently; approved phishing simulations may use this pressure tactic. The rule cannot determine action reachability or user interaction."
    strings:
        $signal_0 = "Prevent legal hold escalation by confirming your work password" ascii wide nocase
        $signal_1 = "/FT /Tx /Ff 8192" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_wire_transfer_token_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a wire-transfer release lure with a hardware-token field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the bank and wire authorization through a trusted channel; fraud-awareness examples may reproduce the demand. A static match does not establish a banking session or successful transfer."
    strings:
        $signal_0 = "Release the pending wire using your hardware token code" ascii wide nocase
        $signal_1 = "/T (Hardware token code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_helpdesk_session_cookie_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a helpdesk diagnostic lure with a session-cookie field and submission action."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the helpdesk case and submission domain; awareness demonstrations may quote session-theft requests. PDF string co-occurrence does not establish a submitted cookie or active support session."
    strings:
        $signal_0 = "Paste your session cookie to complete the helpdesk diagnostic" ascii wide nocase
        $signal_1 = "/T (Session cookie)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-thirteen correlated signatures; review the contextual guardrails.

rule vigor_pdf_vault_sso_recovery_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a vault access lure with a password field and PDF submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the sender, tenant, and form destination independently; authorized awareness material can quote similar language. Static PDF bytes do not prove an active or reachable credential submission."
    strings:
        $signal_0 = "Restore the project vault by verifying your company mailbox password" ascii wide nocase
        $signal_1 = "/T (Vault password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_hr_benefits_reactivation_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a benefits reactivation lure with an employee credential field and submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the request through the benefits administrator and inspect the PDF action graph; training documents may reproduce this scenario. A field label alone does not establish credential collection."
    strings:
        $signal_0 = "Reactivate your employee benefits using your work account password" ascii wide nocase
        $signal_1 = "/T (Work account password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_cloud_invoice_share_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cloud invoice lure with a sign-in field and a PDF form action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the invoice sender, sharing tenant, and destination domain; collaboration exercises can use similar wording. Co-occurring PDF markers do not demonstrate that a user can submit data."
    strings:
        $signal_0 = "Review the shared cloud invoice with your organization sign-in" ascii wide nocase
        $signal_1 = "/T (Organization sign-in)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_payroll_direct_deposit_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a payroll update lure with a banking field and form submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Validate payroll changes through the established HR channel and inspect the actual form destination. Approved security training may contain the same lure; this signature does not establish a live payment workflow."
    strings:
        $signal_0 = "Confirm direct deposit changes with your payroll account passphrase" ascii wide nocase
        $signal_1 = "/T (Payroll passphrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_meeting_voicemail_passcode_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a voicemail lure with a mailbox passcode field and submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the meeting provider, sender, and form target independently; awareness examples may use voicemail themes. Static observations do not show that the PDF contains a usable credential path."
    strings:
        $signal_0 = "Open the executive voicemail by entering your mailbox passcode" ascii wide nocase
        $signal_1 = "/T (Mailbox passcode)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_contract_signature_sso_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a contract-signing lure with an SSO credential field and PDF submission."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the supplier relationship and signing service with a known contact; simulations may reproduce this prompt. Inspect object reachability before inferring a functioning credential form."
    strings:
        $signal_0 = "Sign the revised supplier contract using your company SSO password" ascii wide nocase
        $signal_1 = "/T (Company SSO password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_identity_device_enrollment_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a device enrollment lure with an identity recovery field and submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the device request with the identity team and review the form target; legitimate enrollment guidance can describe recovery steps. This indicator does not prove an active identity flow."
    strings:
        $signal_0 = "Enroll your replacement device with the identity recovery phrase" ascii wide nocase
        $signal_1 = "/T (Identity recovery phrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tax_refund_profile_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tax refund lure with a financial identifier field and submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify tax communications through the official agency channel and inspect the destination independently. Anti-phishing exercises can include similar text; the rule does not establish fraud or user interaction."
    strings:
        $signal_0 = "Release your tax refund by confirming the online banking security code" ascii wide nocase
        $signal_1 = "/T (Banking security code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_support_case_session_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a support case lure with a session cookie field and PDF form submission."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Confirm the helpdesk ticket and submission host through a trusted route; authorized testing material may quote this request. Byte co-occurrence does not show that session data was accessed or transmitted."
    strings:
        $signal_0 = "Keep your support case open by pasting the browser session value" ascii wide nocase
        $signal_1 = "/T (Browser session value)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_repository_invitation_token_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a repository invitation lure with an access token field and submission action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Check the repository owner and organization identity provider; onboarding guides and simulations may mention tokens. Inspect the PDF structure and destination before treating this static match as credential theft."
    strings:
        $signal_0 = "Accept the private code repository invitation with your access token" ascii wide nocase
        $signal_1 = "/T (Repository access token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_secure_message_decryption_gate : pdf_phishing cross_platform attack_t1566_002 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a secure-message lure with a decryption secret field and form action."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.002"
        false_positive_guardrail = "Verify the message service and sender independently; legitimate encrypted-mail instructions can discuss decryption. The signature does not prove a connected form or disclosure of a secret."
    strings:
        $signal_0 = "Read the protected customer message with your decryption secret" ascii wide nocase
        $signal_1 = "/T (Decryption secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-fifteen correlated signatures; review the contextual guardrails.

rule vigor_pdf_ai_workspace_production_key_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an AI workspace activation lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review an AI workspace activation lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Activate the shared AI workspace by submitting your production API key" ascii wide nocase
        $signal_1 = "/T (Production API key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_passkey_private_material_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a passkey repair lure requesting private material with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a passkey repair lure requesting private material, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Repair passkey synchronization by uploading your private authentication key" ascii wide nocase
        $signal_1 = "/T (Private authentication key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_cloud_root_mfa_recovery_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cloud root-account recovery lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a cloud root-account recovery lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Restore root console access with your root MFA recovery code" ascii wide nocase
        $signal_1 = "/T (Root MFA recovery code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_oauth_device_authorization_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a device authorization-code collection lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a device authorization-code collection lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Complete company sign-in by entering the displayed device authorization code" ascii wide nocase
        $signal_1 = "/T (Device authorization code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_password_manager_emergency_kit_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a password-manager emergency-kit lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a password-manager emergency-kit lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Unlock the shared password vault with your emergency kit secret" ascii wide nocase
        $signal_1 = "/T (Emergency kit secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_pension_transfer_banking_pin_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a pension transfer lure requesting a banking PIN with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a pension transfer lure requesting a banking PIN, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Approve your pension transfer by entering your online banking PIN" ascii wide nocase
        $signal_1 = "/T (Online banking PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_courier_customs_card_code_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a courier customs-payment lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a courier customs-payment lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Release the held parcel by confirming your card verification code" ascii wide nocase
        $signal_1 = "/T (Card verification code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_patient_record_recovery_code_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a patient-record account recovery lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a patient-record account recovery lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Retrieve your confidential patient record using the account recovery code" ascii wide nocase
        $signal_1 = "/T (Patient account recovery code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_secure_print_domain_secret_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a secure-print domain-credential lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a secure-print domain-credential lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "View the secure print queue by confirming your domain account password" ascii wide nocase
        $signal_1 = "/T (Domain account password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_source_control_pat_renewal_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a source-control token renewal lure with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a source-control token renewal lure, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Renew repository access by pasting your personal access token" ascii wide nocase
        $signal_1 = "/T (Personal access token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_conference_sso_backup_code_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a conference invitation requesting an SSO backup code with a named secret field and PDF form submission."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review a conference invitation requesting an SSO backup code, the form destination, and the sender's provenance; legitimate forms or awareness documents can quote these observations. Visible co-occurrence does not establish a working form or malicious intent."
    strings:
        $signal_0 = "Join the confidential board meeting with your SSO backup code" ascii wide nocase
        $signal_1 = "/T (SSO backup code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-seventeen correlated signatures; review the contextual guardrails.

rule vigor_pdf_security_key_reset_pin_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a hardware security-key reset lure, a PIN field, and PDF form submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the security-key reset request, form destination, and sender provenance; approved enrollment instructions or awareness materials can quote these observations. Static co-occurrence does not establish an active form or malicious intent."
    strings:
        $signal_0 = "Reset your hardware security key by entering its PIN" ascii wide nocase
        $signal_1 = "/T (Security key PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_saml_signing_key_rotation_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an identity-provider rotation lure requesting a private SAML signing key with a submission action."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the federation key-rotation authorization and submission endpoint; legitimate key-management documentation or training can contain the same request. Visible strings do not establish a reachable form, key disclosure, or malicious intent."
    strings:
        $signal_0 = "Rotate federation trust by submitting your private SAML signing key" ascii wide nocase
        $signal_1 = "/T (Private SAML signing key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_ci_runner_registration_secret_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a build-runner activation lure with a registration-token field and PDF submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the runner registration workflow, requested token scope, and actual destination; deployment guides and security training may quote this combination. Byte co-occurrence alone does not prove a working form or token theft."
    strings:
        $signal_0 = "Restore the build runner by entering your runner registration token" ascii wide nocase
        $signal_1 = "/T (Runner registration token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_mdm_personal_recovery_key_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a managed-device compliance lure requesting a personal disk recovery key with form submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the device-management recovery policy and form recipient; approved recovery procedures and awareness documents may contain these observations. Inspect actual object references because strings alone do not establish key collection."
    strings:
        $signal_0 = "Restore device compliance by submitting your personal disk recovery key" ascii wide nocase
        $signal_1 = "/T (Personal disk recovery key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_vpn_client_private_key_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a VPN renewal lure requesting a client-certificate private key with a PDF submission action."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Validate the VPN certificate renewal procedure and submission destination; authorized certificate migration and training materials can quote this combination. A header and co-occurring text do not prove private-key disclosure or execution."
    strings:
        $signal_0 = "Renew remote access by uploading your VPN client private key" ascii wide nocase
        $signal_1 = "/T (VPN client private key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_database_admin_password_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a database-console recovery lure, an administrator-password field, and PDF submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the database recovery request against the approved identity workflow and inspect the destination; support guides or awareness tests can quote these observations. Static co-occurrence does not establish an active form or credential transfer."
    strings:
        $signal_0 = "Recover the database console by confirming your database administrator password" ascii wide nocase
        $signal_1 = "/T (Database administrator password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_domain_transfer_authorization_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a domain ownership-verification lure requesting a transfer authorization code with PDF submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review registrar authorization, domain ownership, and the form destination; legitimate domain-transfer instructions can request this code. The signature identifies co-occurrence and does not establish an unauthorized transfer or malicious intent."
    strings:
        $signal_0 = "Verify domain ownership by providing your domain transfer authorization code" ascii wide nocase
        $signal_1 = "/T (Domain transfer authorization code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_ssh_private_key_review_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an access-review lure asking for an SSH private key with a named field and submission action."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the access-review owner and why private material is requested, then inspect the form target; training or key-migration documents can quote these strings. Co-occurrence alone does not establish a working form or unauthorized key export."
    strings:
        $signal_0 = "Complete the server access review by uploading your SSH private key" ascii wide nocase
        $signal_1 = "/T (SSH private key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_kubeconfig_revalidation_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a cluster-access revalidation lure with a kubeconfig-token field and PDF submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the cluster operator, token audience and scope, and submission destination; legitimate support or training documents may quote the request. Raw strings do not establish a valid token, active form, or malicious intent."
    strings:
        $signal_0 = "Revalidate cluster access by submitting your kubeconfig bearer token" ascii wide nocase
        $signal_1 = "/T (Kubeconfig bearer token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_payroll_redirect_sms_otp_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a salary redirection lure with an SMS authorization-code field and submission action."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the payroll change authorization, requester identity, and form destination; approved payment workflows and awareness exercises can contain this request. Co-occurring PDF text does not prove authorization bypass or credential disclosure."
    strings:
        $signal_0 = "Confirm the new salary account with the SMS payment authorization code" ascii wide nocase
        $signal_1 = "/T (SMS payment authorization code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_identity_session_token_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an identity-session restoration lure, a session-token field, and PDF submission."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Inspect the session-restoration request, sender provenance, and submission endpoint; security demonstrations may quote this combination. A PDF header and matching strings do not prove a functioning form, token validity, or session theft."
    strings:
        $signal_0 = "Restore your identity session by pasting the current browser session token" ascii wide nocase
        $signal_1 = "/T (Browser session token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-nineteen correlated signatures; review the contextual guardrails.

rule vigor_pdf_authenticator_setup_secret_sync : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an authenticator synchronization lure with a setup-secret field and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the authenticator enrollment owner and form recipient; approved enrollment documentation or awareness exercises can quote setup-secret requests. Inspect PDF object references because visible co-occurrence does not establish a working form or secret disclosure."
    strings:
        $signal_0 = "Synchronize your authenticator by pasting its setup secret" ascii wide nocase
        $signal_1 = "/T (Authenticator setup secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_dkim_private_key_activation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a mail-domain activation lure requesting a private DKIM signing key with PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the mail-domain change authorization and actual submission endpoint; key-migration instructions and training may describe this request. Public DNS records do not require private key disclosure, and byte matches alone do not prove an active form or malicious intent."
    strings:
        $signal_0 = "Activate outbound mail by uploading your private DKIM signing key" ascii wide nocase
        $signal_1 = "/T (Private DKIM signing key)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_scim_bearer_token_repair : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a provisioning repair lure, a SCIM bearer-token field, and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the provisioning administrator, requested token scope, and form destination; authorized SCIM integration guides may include these observations. Inspect the document object graph and recipient before inferring token collection or an unauthorized identity change."
    strings:
        $signal_0 = "Repair user provisioning by entering your SCIM bearer token" ascii wide nocase
        $signal_1 = "/T (SCIM bearer token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_registry_robot_password_revalidation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an artifact-access restoration lure with a registry robot password and a PDF submission action."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the artifact registry operator, service-account scope, and actual form target; support documentation and awareness tests can quote this combination. A PDF header and co-occurring text do not establish credential transfer or a reachable action."
    strings:
        $signal_0 = "Restore artifact downloads by confirming your registry robot password" ascii wide nocase
        $signal_1 = "/T (Registry robot password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_backup_totp_recovery_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a backup-console recovery lure requesting a current authenticator code with form submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the backup recovery incident, requester identity, and submission endpoint; legitimate recovery training can contain these strings. Check live object references and the authentication workflow because byte co-occurrence does not prove a functioning credential relay."
    strings:
        $signal_0 = "Unlock the backup console with your current authenticator code" ascii wide nocase
        $signal_1 = "/T (Backup console authenticator code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_esim_transfer_pin_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an eSIM transfer lure with an account transfer PIN field and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the carrier request, account owner authorization, and submission destination; approved porting guides or awareness material can describe transfer PINs. Static strings do not establish a valid PIN, a working form, or an unauthorized number transfer."
    strings:
        $signal_0 = "Prevent mobile service suspension by entering your account transfer PIN" ascii wide nocase
        $signal_1 = "/T (Mobile account transfer PIN)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tax_identity_verification_code_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tax-refund lure with an identity verification code and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the tax authority, refund case, and actual recipient; approved identity-verification guides and awareness exercises can contain similar requests. Matching observations do not establish an active form, valid identity evidence, or unauthorized disclosure."
    strings:
        $signal_0 = "Release the pending tax refund with your identity verification code" ascii wide nocase
        $signal_1 = "/T (Tax identity verification code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_treasury_swift_release_otp_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a treasury payment-release lure with a SWIFT authorization code and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the payment instruction, treasury approval chain, and form endpoint; sanctioned payment simulations may quote these observations. A PDF signature and matching strings do not prove payment authorization, code validity, or a reachable submission action."
    strings:
        $signal_0 = "Release the held SWIFT payment by providing the treasury authorization code" ascii wide nocase
        $signal_1 = "/T (Treasury payment authorization code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_saas_personal_api_token_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a workspace reactivation lure with a personal API-token field and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the workspace administrator, token privileges, and actual submission endpoint; integration documentation or security training can contain token-entry instructions. Static co-occurrence does not establish a valid token, an active form, or credential theft."
    strings:
        $signal_0 = "Reactivate the workspace by pasting your personal API token" ascii wide nocase
        $signal_1 = "/T (Workspace personal API token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_remote_support_pairing_code_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a remote-support access lure with a device pairing-code field and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the support case, remote-access operator, and form destination; authorized support instructions may request a pairing code. Inspect the actual PDF action and session ownership before inferring unauthorized remote access from these strings."
    strings:
        $signal_0 = "Complete the support security check by entering your remote access pairing code" ascii wide nocase
        $signal_1 = "/T (Remote support pairing code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_certificate_pfx_unlock_password_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a certificate validation lure with a PFX archive password and PDF submission."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Review the certificate-validation owner, archive handling policy, and destination; legitimate certificate migration guides and awareness documents can quote this request. Matching raw bytes do not establish an active form, private-key access, or malicious intent."
    strings:
        $signal_0 = "Validate the signing certificate by providing its PFX archive password" ascii wide nocase
        $signal_1 = "/T (PFX archive password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-one correlated signatures; review the contextual guardrails.

rule vigor_pdf_vendor_invoice_portal_reauthentication : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an invoice review lure with an account password field and form submission action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the invoice case, portal owner, and actual form destination; legitimate training may quote password requests. Inspect PDF object references because visible strings do not prove an active submission action."
    strings:
        $signal_0 = "Review the pending vendor invoice in the secure portal" ascii wide nocase
        $signal_1 = "/T (Portal account password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_payroll_direct_deposit_update : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a payroll change lure with bank verification fields and a PDF form action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the payroll change through the established HR channel and inspect the form recipient; policy documents may describe bank verification. Byte co-occurrence does not prove a functioning form or unauthorized transfer."
    strings:
        $signal_0 = "Confirm the payroll deposit change before the next pay cycle" ascii wide nocase
        $signal_1 = "/T (Bank verification code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_shared_document_session_restore : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a shared-document access lure with a recovery secret field and submission action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Validate the document owner, identity provider, and submission endpoint; support guides may discuss recovery. Inspect the PDF object graph before inferring credential collection."
    strings:
        $signal_0 = "Restore access to the shared project document" ascii wide nocase
        $signal_1 = "/T (Recovery secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_voicemail_transcript_auth_gate : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a voicemail transcript lure with a mailbox passcode field and PDF submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the telephony service and request through a known channel; awareness exercises can include passcode prompts. Static strings do not establish a live form or an actual mailbox disclosure."
    strings:
        $signal_0 = "Open the protected voicemail transcript before it expires" ascii wide nocase
        $signal_1 = "/T (Mailbox passcode)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_shipping_customs_release_code : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a parcel release lure with a customs verification code field and form action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the carrier, tracking record, and form destination; legitimate customs notices can reference verification codes. A PDF header and text matches alone do not establish a real shipment or active submission."
    strings:
        $signal_0 = "Release the held shipment after customs verification" ascii wide nocase
        $signal_1 = "/T (Customs verification code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_cloud_workspace_policy_acknowledgment : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a workspace policy lure with an identity token field and PDF submission action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the policy publisher and whether the requested token is part of an approved workflow; training material may discuss identity tokens. Inspect object references and recipient before inferring token theft."
    strings:
        $signal_0 = "Acknowledge the updated workspace access policy" ascii wide nocase
        $signal_1 = "/T (Workspace identity token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_health_benefits_enrollment_recheck : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a benefits enrollment lure with a member verification field and form submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Confirm the benefits administrator and enrollment case independently; official guides may describe member verification. Matching bytes do not prove a working form, valid code, or unauthorized data collection."
    strings:
        $signal_0 = "Recheck your benefits enrollment before coverage begins" ascii wide nocase
        $signal_1 = "/T (Member verification code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_source_repository_access_review : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a repository access lure with a developer token field and PDF form action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the repository owner, requested token scope, and actual destination; approved onboarding material can discuss access tokens. Inspect the document action and identity workflow before treating the match as credential capture."
    strings:
        $signal_0 = "Restore source repository access by completing this review" ascii wide nocase
        $signal_1 = "/T (Developer access token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_meeting_recording_expired_link : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a meeting recording lure with an account recovery field and PDF submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Validate the meeting host and recording service through a known channel; support documentation may discuss account recovery. Visible co-occurrence does not prove a functioning credential relay."
    strings:
        $signal_0 = "Renew access to the expired meeting recording" ascii wide nocase
        $signal_1 = "/T (Account recovery phrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_device_enrollment_certificate_refresh : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a device enrollment lure with a certificate archive password field and form action."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify device-management ownership and certificate handling policy; legitimate enrollment instructions can mention archive passwords. Inspect the PDF action and recipient before inferring secret disclosure."
    strings:
        $signal_0 = "Refresh the device enrollment certificate to keep sync enabled" ascii wide nocase
        $signal_1 = "/T (Certificate archive password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_customer_refund_claim_validation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a refund lure with a payment account confirmation field and PDF submission."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Check the merchant, case identifier, and payment channel independently; authorized refund guides may use confirmation language. Static observations do not establish an active form or unauthorized payment change."
    strings:
        $signal_0 = "Validate the customer refund claim to release the balance" ascii wide nocase
        $signal_1 = "/T (Payment account confirmation)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

// Iteration-twenty-three correlated signatures; review the contextual guardrails.

rule vigor_pdf_procurement_bid_unlock : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a procurement bid unlock lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the bid owner and procurement portal through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Unlock the confidential procurement bid before tender close" ascii wide nocase
        $signal_1 = "/T (Procurement portal password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_timesheet_payment_release : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a timesheet payment release lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the payroll case and approved identity workflow through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Release the held timesheet payment after account verification" ascii wide nocase
        $signal_1 = "/T (Payroll portal secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_legal_hold_mailbox_review : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legal hold mailbox review lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the legal case and mailbox administrator through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Review the legal hold notice using your mailbox recovery code" ascii wide nocase
        $signal_1 = "/T (Mailbox recovery code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_tax_statement_correction : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a tax statement correction lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the tax issuer and official correction channel through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Correct the annual tax statement through the protected form" ascii wide nocase
        $signal_1 = "/T (Tax account passphrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_mfa_device_replacement : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a mfa device replacement lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the identity provider and device replacement request through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Approve the replacement authenticator by entering a backup code" ascii wide nocase
        $signal_1 = "/T (Authenticator backup code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_escrow_disbursement_confirmation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a escrow disbursement confirmation lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the escrow agent and disbursement instructions through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Confirm escrow disbursement with the banking access secret" ascii wide nocase
        $signal_1 = "/T (Banking access secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_package_signing_key_renewal : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a package signing key renewal lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the release owner and key custody policy through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Renew the package signing identity to resume release uploads" ascii wide nocase
        $signal_1 = "/T (Signing key passphrase)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_insurance_claim_document_unlock : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a insurance claim document unlock lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the insurer and claim reference through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Unlock the insurance claim documents with the member portal secret" ascii wide nocase
        $signal_1 = "/T (Member portal secret)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_travel_expense_reimbursement : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a travel expense reimbursement lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the travel administrator and reimbursement case through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Verify the travel expense reimbursement using the account code" ascii wide nocase
        $signal_1 = "/T (Reimbursement account code)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_secure_fax_mailbox_validation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a secure fax mailbox validation lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the fax service and sender identity through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Validate the recipient mailbox to open the secure fax pages" ascii wide nocase
        $signal_1 = "/T (Fax mailbox password)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}

rule vigor_pdf_federated_device_activation : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a federated device activation lure with a sensitive form field and submission action."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Verify the device enrollment owner and recovery policy through a known channel and inspect the actual form recipient. Awareness exercises and support documents may quote these requests; visible strings do not establish an active action or credential disclosure."
    strings:
        $signal_0 = "Activate the federated work device with the recovery token" ascii wide nocase
        $signal_1 = "/T (Federated recovery token)" ascii wide nocase
        $signal_2 = "/S /SubmitForm" ascii wide nocase
        $pdf = { 25 50 44 46 2D }
    condition:
        $pdf at 0 and $signal_0 and $signal_1 and $signal_2
}
