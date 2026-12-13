// Vigor portable rules: paired indicators with explicit review guardrails.

rule vigor_java_jndi_ldap_lookup : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI lookup call with an LDAP naming scheme."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "InitialContext.lookup(" ascii nocase
        $signal_b = "ldap://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_jndi_rmi_lookup : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI lookup call with an RMI naming scheme."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "InitialContext.lookup(" ascii nocase
        $signal_b = "rmi://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_jndi_dns_lookup : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI lookup call with a DNS naming scheme."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "InitialContext.lookup(" ascii nocase
        $signal_b = "dns://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_runtime_exec_string : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Java runtime process creation with a command-string overload."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "Runtime.getRuntime()" ascii nocase
        $signal_b = ".exec(String" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_processbuilder_shell_target : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates process-builder use with a shell executable token."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "new ProcessBuilder(" ascii nocase
        $signal_b = "cmd.exe" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_processbuilder_unix_shell : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates process-builder use with a Unix shell executable token."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "new ProcessBuilder(" ascii nocase
        $signal_b = "/bin/sh" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_script_engine_eval : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a script-engine factory with dynamic evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "ScriptEngineManager" ascii nocase
        $signal_b = ".eval(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_nashorn_runtime_bridge : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a legacy JavaScript engine with a Java runtime bridge."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "NashornScriptEngine" ascii nocase
        $signal_b = "Java.type(\"java.lang.Runtime\")" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_groovy_shell_evaluate : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Groovy shell with direct script evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "GroovyShell" ascii nocase
        $signal_b = ".evaluate(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_javascript_engine_eval : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JavaScript engine name with direct evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "getEngineByName(\"JavaScript\")" ascii nocase
        $signal_b = ".eval(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_objectinputstream_read_object : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Java object deserialization with a custom class resolver."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "ObjectInputStream.readObject(" ascii nocase
        $signal_b = "resolveClass(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_externalizable_read_external : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates externalizable object handling with custom read logic."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "implements Externalizable" ascii nocase
        $signal_b = "readExternal(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_xmldecoder_constructor : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates XML object decoding with reflective construction."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "XMLDecoder(" ascii nocase
        $signal_b = "newStatement(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_xstream_processbuilder_alias : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an XStream process-builder alias with a process invocation field."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "<process class=\"java.lang.ProcessBuilder\"" ascii nocase
        $signal_b = "<command>" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_groovy_invoker_transformer : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Groovy invocation transformer with a chained transformer sequence."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "InvokerTransformer" ascii nocase
        $signal_b = "ChainedTransformer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_commons_collections_functor_chain : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Commons Collections functor serialization with a transformer chain."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "org.apache.commons.collections.functors" ascii nocase
        $signal_b = "ChainedTransformer" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_spring_methodinvoker_runtime : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring method invoker with a runtime method target."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "MethodInvokingFactoryBean" ascii nocase
        $signal_b = "Runtime.getRuntime" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_javassist_classdefinition : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Javassist bytecode construction with class definition."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "CtClass.toBytecode(" ascii nocase
        $signal_b = "defineClass(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_reflective_classloader_define : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a custom class loader with reflective class definition."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "extends ClassLoader" ascii nocase
        $signal_b = "defineClass(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_urlclassloader_remote_jar : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a URL class loader with a remote JAR reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "URLClassLoader(" ascii nocase
        $signal_b = ".jar?download=" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_manifest_agent_entry : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Java agent manifest with a premain entry point."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "Premain-Class:" ascii nocase
        $signal_b = "Can-Redefine-Classes: true" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_class_static_initializer_script : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a class initializer with a script-engine reference."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "<clinit>" ascii nocase
        $signal_b = "javax/script/ScriptEngineManager" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_class_constant_runtime_exec : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates class constant-pool content with runtime process creation."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "java/lang/Runtime" ascii nocase
        $signal_b = "exec(Ljava/lang/String;)" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_class_constant_process_builder : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates class constant-pool content with process-builder construction."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "java/lang/ProcessBuilder" ascii nocase
        $signal_b = "start()Ljava/lang/Process;" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_jndi_context_factory_remote : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a remote naming scheme with a custom context-factory property."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "java.naming.factory.initial" ascii nocase
        $signal_b = "ldap://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_jndi_provider_url_rmi : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a naming provider URL property with an RMI scheme."
        date = "2026-12-02"
        version = "2.0"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "java.naming.provider.url" ascii nocase
        $signal_b = "rmi://" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_groovy_classloader_parse : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Groovy class loader with source parsing behavior."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "GroovyClassLoader" ascii nocase
        $signal_b = ".parseClass(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_jruby_runtime_eval : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JRuby runtime bridge with dynamic evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "org.jruby.embed.ScriptingContainer" ascii nocase
        $signal_b = "runScriptlet(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_serialized_proxy_handler : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates serialized invocation handling with a dynamic proxy handler."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "readObject(" ascii nocase
        $signal_b = "Proxy.newProxyInstance(" ascii nocase
    condition:
        $signal_a and $signal_b
}

rule vigor_java_classloader_script_resource : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates class-loader resource access with script evaluation."
        date = "2026-12-02"
        version = "2.0"
        severity = "medium"
        severity_weight = 50
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Frameworks and application servers may use reflection or naming services; inspect the call path, configuration, and deployed artifact provenance."
    strings:
        $signal_a = "getResourceAsStream(" ascii nocase
        $signal_b = "ScriptEngineManager" ascii nocase
    condition:
        $signal_a and $signal_b
}
