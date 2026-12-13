// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_email_reply_to_sender_mismatch : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates sender/reply headers with failed DMARC and a credential-verification lure. Domain comparison is performed by the email parser."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "Reply-To:" ascii nocase
        $signal_b = "From:" ascii nocase
        $signal_c = "dmarc=fail" ascii nocase
        $signal_d = "verify your account" ascii nocase
    condition:
        all of them
}

rule vigor_email_spf_fail_sender_claim : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an SPF failure with an authenticated sender claim."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "spf=fail" ascii nocase
        $signal_b = "Authentication-Results:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_dkim_fail_display_name : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DKIM failure with a display-name identity claim."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "dkim=fail" ascii nocase
        $signal_b = "From:" ascii nocase
            $signal_c = "dmarc=fail" ascii nocase
        $signal_d = "verify your account" ascii nocase
condition:
        all of them
}

rule vigor_email_dmarc_fail_reply_path : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a DMARC failure with a separate reply path."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "dmarc=fail" ascii nocase
        $signal_b = "Reply-To:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_html_form_remote_post : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML form with an external POST destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "<form" ascii nocase
        $signal_b = "method=\"post\" action=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_html_password_field_remote_form : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a password input with a remote HTML form target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "type=\"password\"" ascii nocase
        $signal_b = "<form action=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_hidden_iframe_remote_host : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a hidden frame with a remote host reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "<iframe" ascii nocase
        $signal_b = "display:none" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_anchor_text_destination_mismatch : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a displayed organization name with an unrelated anchor destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = ">Contoso secure portal</a>" ascii nocase
        $signal_b = "href=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_data_uri_html_attachment : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a data URI with an HTML attachment filename."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "data:text/html;base64," ascii nocase
        $signal_b = "filename=\"notice.html\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_double_extension_attachment : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a document-like attachment name with an executable suffix."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"invoice.pdf" ascii nocase
        $signal_b = ".exe\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_script_attachment_content_type : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a script attachment name with an executable content type."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"summary.js\"" ascii nocase
        $signal_b = "application/x-javascript" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_html_attachment_active_content : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTML attachment name with active HTML content."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"document.html\"" ascii nocase
        $signal_b = "Content-Type: text/html" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_calendar_external_uri : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a calendar event with an external URI property."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "Content-Type: text/calendar" ascii nocase
        $signal_b = "ATTACH;VALUE=URI:https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_calendar_organizer_mismatch : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an organizer address with a distinct sender identity."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "ORGANIZER;CN=" ascii nocase
        $signal_b = "From:" ascii nocase
            $signal_c = "dmarc=fail" ascii nocase
        $signal_d = "verify your account" ascii nocase
condition:
        all of them
}

rule vigor_email_qr_remote_login_marker : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates QR-code imagery metadata with a remote login destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "Content-Type: image/png" ascii nocase
        $signal_b = "https://account-login." ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_external_image_tracking_token : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a remote image with a per-recipient tracking token."
        date = "2026-12-02"
        version = "2.0"
        severity = "low"
        severity_weight = 25
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "<img src=\"https://" ascii nocase
        $signal_b = "?recipient=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_urgent_payment_link : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates payment urgency language with an external payment link."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "payment required today" ascii nocase
        $signal_b = "href=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_password_expiry_remote_form : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an account-expiry notice with a remote password form."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "password expires today" ascii nocase
        $signal_b = "<form action=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_mailto_external_reply_domain : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a mail link with an external reply destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "<a href=\"mailto:" ascii nocase
        $signal_b = "@outlook.com" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_sender_domain_lookalike : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a sender display name with a lookalike-domain marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "From: Support Desk" ascii nocase
        $signal_b = "xn--" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_link_redirect_parameter : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a login-themed link with a nested redirect destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "href=\"https://" ascii nocase
        $signal_b = "redirect_uri=https%3A" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_link_numeric_ip_host : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a web link with a literal documentation-range host."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "href=\"https://" ascii nocase
        $signal_b = "203.0.113." ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_attachment_iso_content_type : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a disk-image attachment name with its MIME type."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"update.iso\"" ascii nocase
        $signal_b = "application/x-iso9660-image" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_attachment_lnk_content_type : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a shortcut attachment name with a Windows link content type."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"details.lnk\"" ascii nocase
        $signal_b = "application/x-ms-shortcut" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_attachment_one_note_container : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a OneNote attachment name with its vendor media type."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"agenda.one\"" ascii nocase
        $signal_b = "application/onenote" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_suspicious_archive_attachment : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an archive attachment with a password-protection prompt."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "filename=\"documents.zip\"" ascii nocase
        $signal_b = "password is in the message" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_external_sender_display_name : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an external-sender banner with an executive display name."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "X-External-Sender: yes" ascii nocase
        $signal_b = "From: Chief Executive" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_authentication_fail_executable : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates failed sender authentication with an executable attachment."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "Authentication-Results: fail" ascii nocase
        $signal_b = "filename=\"report.scr\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_html_obfuscated_anchor_text : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a hidden anchor label with a remote destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "font-size:0" ascii nocase
        $signal_b = "href=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_email_html_svg_remote_link : email_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates embedded SVG content with an external hyperlink."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "email_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "Mail gateways and legitimate campaigns can use links and attachments; review authentication results, sender alignment, and destination reputation."
    strings:
        $signal_a = "Content-Type: image/svg+xml" ascii nocase
        $signal_b = "xlink:href=\"https://" ascii nocase
    condition:
        $signal_a and $signal_b
}
