// Vigor portable rules: paired indicators with explicit review guardrails.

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

rule vigor_pdf_form_external_submit : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an interactive PDF form with an external submission target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/AcroForm" ascii nocase
        $signal_b = "/S /SubmitForm" ascii nocase
    condition:
        $signal_a and $signal_b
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

rule vigor_pdf_button_remote_submit : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF button field with a remote submission action."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/FT /Btn" ascii nocase
        $signal_b = "/S /SubmitForm" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_text_field_submit_action : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an editable text field with a submit-form action."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/FT /Tx" ascii nocase
        $signal_b = "/S /SubmitForm" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_annotation_hidden_rect : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an external URI annotation with a zero-area clickable region."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "/Rect [0 0 0 0]" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_launch_action_document_name : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF launch action with an embedded document target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /Launch" ascii nocase
        $signal_b = "/F (invoice.doc" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_action_shortener_hint : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a link annotation with a URL shortener destination marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "bit.ly/" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_action_numeric_host : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a URI action with a numeric host notation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /URI" ascii nocase
        $signal_b = "https://185." ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_submit_action_mail_scheme : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates form submission with a mail-protocol destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /SubmitForm" ascii nocase
        $signal_b = "mailto:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_open_action_remote_file : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates automatic opening with a remote file specification."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/OpenAction" ascii nocase
        $signal_b = "/FS /URL" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_go_to_remote_web_target : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a remote go-to action with an external web destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /GoToR" ascii nocase
        $signal_b = "/F (https:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_link_annotation_encoded_host : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a link annotation with a percent-encoded host marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "%2F%2F" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_form_submit_include_annotations : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates form submission with inclusion of document annotations."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /SubmitForm" ascii nocase
        $signal_b = "/IncludeAnnots" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_action_new_window : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an external URI action with forced new-window behavior."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /URI" ascii nocase
        $signal_b = "/NewWindow true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_widget_submit_on_focus : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a form widget focus event with automatic form submission."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Widget" ascii nocase
        $signal_b = "/AA << /Fo" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_document_open_mail_action : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates document-open behavior with an embedded mail action."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/OpenAction" ascii nocase
        $signal_b = "/S /URI (mailto:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_rich_media_remote_reference : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates rich-media content with a remote resource reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/RichMedia" ascii nocase
        $signal_b = "/Asset (https:" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_link_annotation_login_path : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a PDF link action with a credential-entry path hint."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "/login?" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_form_action_submit_coordinates : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a submit-form action with an interactive coordinate trigger."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /SubmitForm" ascii nocase
        $signal_b = "/T (Continue)" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_external_uri_mixed_script_host : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a URI action with an internationalized host encoding marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /URI" ascii nocase
        $signal_b = "xn--" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_launch_action_shell_document : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a launch action with a deceptive document-like target name."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /Launch" ascii nocase
        $signal_b = "/F (statement.pdf." ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_action_redirect_parameter : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a URI action with a redirect parameter in its destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /URI" ascii nocase
        $signal_b = "redirect=https:" ascii nocase
    condition:
        $signal_a and $signal_b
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

rule vigor_pdf_uri_action_domain_literal : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a link annotation with a literal IPv4 destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/Subtype /Link" ascii nocase
        $signal_b = "https://203.0.113." ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_open_action_redirect_chain : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates automatic opening with a multi-hop redirect marker."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/OpenAction" ascii nocase
        $signal_b = "302?next=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_signature_field_external_submit : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a signature field with a remote submit action."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/FT /Sig" ascii nocase
        $signal_b = "/S /SubmitForm" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_uri_action_nonstandard_port : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an external URI action with a nonstandard web port."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/S /URI" ascii nocase
        $signal_b = "https://portal.example:8447" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_pdf_embedded_file_open_prompt : pdf_phishing cross_platform attack_t1566_001 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an embedded-file specification with an automatic open action."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "pdf_phishing"
        mitre_attack = "T1566.001"
        false_positive_guardrail = "PDF viewers, document conversion, and accessibility workflows can retain active content; inspect the full object relationships, destination, and provenance."
    strings:
        $signal_a = "/EmbeddedFiles" ascii nocase
        $signal_b = "/OpenAction" ascii nocase
    condition:
        $signal_a and $signal_b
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
