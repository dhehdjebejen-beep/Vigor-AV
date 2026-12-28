// Engine guardrails retained after Studio retired these five phishing rules.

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

rule vigor_pdf_link_action_external_uri : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF link action with an account-verification and password lure."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "/A << /S /URI" ascii nocase
        $signal_c = "verify your account" ascii nocase
        $signal_d = "password" ascii nocase
    condition:
        all of them
}

rule vigor_pdf_open_action_external_target : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates automatic external navigation with an account-verification and password lure."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/OpenAction" ascii nocase
        $signal_b = "/URI (https://" ascii nocase
        $signal_c = "verify your account" ascii nocase
        $signal_d = "password" ascii nocase
    condition:
        all of them
}

rule vigor_pdf_form_submit_post_flag : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates GET-style form submission with account-verification and password lures."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /SubmitForm" ascii nocase
        $signal_b = "/Flags 4" ascii nocase
        $signal_c = "verify your account" ascii nocase
        $signal_d = "password" ascii nocase
    condition:
        all of them
}

rule vigor_pdf_annotation_action_submit : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF annotation action with form-data submission."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Type /Annot" ascii nocase
        $signal_b = "/S /SubmitForm" ascii nocase
        $signal_c = "verify your account" ascii nocase
        $signal_d = "password" ascii nocase
    condition:
        all of them
}
