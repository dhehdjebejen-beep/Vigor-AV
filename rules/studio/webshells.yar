// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_php_request_shell_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects PHP request input passed to a shell execution function."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Authorized web administration code may launch commands; review route access controls and source provenance."
    strings:
        $signal_a = "$_GET" ascii nocase
        $signal_b = "shell_exec" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_post_eval_decode : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects POST input combined with dynamic evaluation and decoding."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Some legacy application code evaluates encoded configuration; verify strict input validation and route exposure."
    strings:
        $signal_a = "$_POST" ascii nocase
        $signal_b = "base64_decode" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_system_request_parameter : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a request parameter passed to PHP system execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Administrative diagnostics may run bounded commands; inspect authentication and allowlisting."
    strings:
        $signal_a = "REQUEST" ascii nocase
        $signal_b = "system(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_asp_request_process_start : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects ASP request access paired with process startup APIs."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Internal support endpoints may start utilities; validate authentication and fixed command arguments."
    strings:
        $signal_a = "Request[" ascii nocase
        $signal_b = "Process.Start" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_asp_shell_object_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects classic ASP shell object creation with command execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Legacy maintenance pages may wrap fixed tools; confirm the endpoint is restricted and arguments are constant."
    strings:
        $signal_a = "WScript.Shell" ascii nocase
        $signal_b = ".Run" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jsp_runtime_request_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a JSP request parameter passed to Java runtime execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Some management consoles execute diagnostics; verify role checks and strict command allowlists."
    strings:
        $signal_a = "getParameter" ascii nocase
        $signal_b = "Runtime.getRuntime" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jsp_processbuilder_request : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Java process building close to servlet request handling."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Application servers may launch helper processes; inspect call paths and request validation."
    strings:
        $signal_a = "ProcessBuilder" ascii nocase
        $signal_b = "HttpServletRequest" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aspx_command_parameter_shell : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects ASP.NET command-line construction from a request parameter."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Authenticated admin pages may execute fixed diagnostics; verify input is not concatenated."
    strings:
        $signal_a = "Request.QueryString" ascii nocase
        $signal_b = "cmd.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_node_http_parameter_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Node request parameter handling paired with child process execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Build tools and admin APIs may invoke fixed child processes; inspect route exposure and argument handling."
    strings:
        $signal_a = "req.query" ascii nocase
        $signal_b = "child_process.exec" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_flask_parameter_shell : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects Flask query access paired with a shell subprocess call."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Internal job runners may launch subprocesses; confirm values are validated and not user-controlled."
    strings:
        $signal_a = "request.args" ascii nocase
        $signal_b = "subprocess.Popen" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_cgi_parameter_shell_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects CGI query parsing paired with shell command execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Legacy CGI maintenance utilities may run fixed commands; check network exposure and input handling."
    strings:
        $signal_a = "QUERY_STRING" ascii nocase
        $signal_b = "os.popen" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_generic_web_request_command_dispatch : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Detects a web request command field paired with a process invocation API."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Admin consoles may dispatch bounded commands; verify strong authentication and command allowlisting."
    strings:
        $signal_a = "parameter cmd" ascii nocase
        $signal_b = "Process.Start" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_cookie_assert : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PHP cookie input with assertion execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Legacy PHP diagnostics may use assertions; inspect data flow and authentication."
    strings:
        $signal_a = "$_COOKIE" ascii nocase
        $signal_b = "assert(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_request_passthru : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PHP request input with command passthrough."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Administration endpoints may launch commands; require fixed arguments and access controls."
    strings:
        $signal_a = "$_REQUEST" ascii nocase
        $signal_b = "passthru(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_post_preg_replace_eval : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PHP POST input with legacy evaluated replacement patterns."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Legacy text tools may include examples; inspect whether input reaches evaluation."
    strings:
        $signal_a = "$_POST" ascii nocase
        $signal_b = "/.*/e\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jsp_script_engine_eval : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs JSP request input with script engine evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Management consoles may embed engines; verify input validation and route roles."
    strings:
        $signal_a = "request.getParameter" ascii nocase
        $signal_b = "ScriptEngineManager" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_aspx_post_powershell : webshells windows attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs ASP.NET form input with a PowerShell automation host."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Admin portals may host PowerShell; verify authorization and constrained commands."
    strings:
        $signal_a = "Request.Form" ascii nocase
        $signal_b = "System.Management.Automation" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_node_body_spawn_shell : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Node request body input with shell subprocess creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Build endpoints may spawn helpers; inspect argument validation and authentication."
    strings:
        $signal_a = "req.body" ascii nocase
        $signal_b = "spawnSync" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_python_form_os_system : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Python web form input with system command execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Internal automation may run commands; verify fixed command templates and route access."
    strings:
        $signal_a = "request.form" ascii nocase
        $signal_b = "os.system" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_ruby_params_kernel_exec : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Ruby web parameters with kernel command execution."
        date = "2026-12-02"
        version = "2.0"
        severity = "critical"
        severity_weight = 100
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Support routes may run diagnostics; verify strict command allowlists."
    strings:
        $signal_a = "params[:cmd]" ascii nocase
        $signal_b = "Kernel.system" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_php_upload_move_backdoor : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs PHP file upload input with a PHP script upload destination."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "CMS installers upload code legitimately; verify authenticated package validation."
    strings:
        $signal_a = "move_uploaded_file" ascii nocase
        $signal_b = ".php\"" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_jsp_base64_class_loader : webshells cross_platform attack_t1505_003 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs servlet request input with dynamic class definition."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "webshells"
        mitre_attack = "T1505.003"
        false_positive_guardrail = "Java plugin managers may load classes; verify class origin and endpoint authorization."
    strings:
        $signal_a = "getParameter(" ascii nocase
        $signal_b = "defineClass(" ascii nocase
    condition:
        $signal_a and $signal_b
}
