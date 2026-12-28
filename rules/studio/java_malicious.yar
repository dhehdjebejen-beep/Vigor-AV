// Format-anchored portable rules; review contextual guardrails.

rule vigor_java_jndi_ldap_lookup : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI LDAP context with process-construction behavior."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Confirm endpoint trust and process arguments; ordinary directory lookups alone must remain clean."
    strings:
        $signal_0 = "javax/naming/InitialContext" ascii nocase
        $signal_0_dot = "javax.naming.InitialContext" ascii nocase
        $signal_1 = "java/lang/ProcessBuilder" ascii nocase
        $signal_1_dot = "java.lang.ProcessBuilder" ascii nocase
        $signal_2 = "ldap://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_jndi_rmi_lookup : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI RMI context with process-construction behavior."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Review endpoint trust and process arguments; static archive co-occurrence does not establish data flow."
    strings:
        $signal_0 = "javax/naming/InitialContext" ascii nocase
        $signal_0_dot = "javax.naming.InitialContext" ascii nocase
        $signal_1 = "java/lang/ProcessBuilder" ascii nocase
        $signal_1_dot = "java.lang.ProcessBuilder" ascii nocase
        $signal_2 = "rmi://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_jndi_dns_lookup : java_malicious cross_platform attack_t1071_004 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI DNS context with process-construction behavior."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1071.004"
        false_positive_guardrail = "Inspect query construction and process arguments; ordinary Java DNS lookup clients must remain clean."
    strings:
        $signal_0 = "javax/naming/InitialContext" ascii nocase
        $signal_0_dot = "javax.naming.InitialContext" ascii nocase
        $signal_1 = "java/lang/ProcessBuilder" ascii nocase
        $signal_1_dot = "java.lang.ProcessBuilder" ascii nocase
        $signal_2 = "dns://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_jndi_process_factory : java_malicious cross_platform attack_t1059 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI object factory with process-construction behavior."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059"
        false_positive_guardrail = "Verify factory registration, origin, and process arguments; integration tools may launch helpers."
    strings:
        $signal_0 = "javax/naming/spi/ObjectFactory" ascii nocase
        $signal_0_dot = "javax.naming.spi.ObjectFactory" ascii nocase
        $signal_1 = "getObjectInstance" ascii nocase
        $signal_2 = "java/lang/ProcessBuilder" ascii nocase
        $signal_2_dot = "java.lang.ProcessBuilder" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and $signal_1 and ($signal_2 or $signal_2_dot)
}

rule vigor_java_jndi_remote_factory : java_malicious cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JNDI reference with remote factory-location metadata."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1105"
        false_positive_guardrail = "Check the factory codebase and runtime remote-loading policy; approved naming services may match."
    strings:
        $signal_0 = "javax/naming/Reference" ascii nocase
        $signal_0_dot = "javax.naming.Reference" ascii nocase
        $signal_1 = "javaFactoryLocation" ascii nocase
        $signal_2 = "http://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and $signal_1 and $signal_2
}

rule vigor_java_log4j_jndi_expression : java_malicious cross_platform attack_t1190 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Log4j marker and LDAP JNDI expression with runtime process access."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1190"
        false_positive_guardrail = "Inspect expression reachability and dependency version; scanners and training archives may quote it."
    strings:
        $signal_0 = "log4j" ascii nocase
        $signal_1 = "${jndi:ldap://" ascii nocase
        $signal_2 = "java/lang/Runtime" ascii nocase
        $signal_2_dot = "java.lang.Runtime" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and $signal_0 and $signal_1 and ($signal_2 or $signal_2_dot)
}

rule vigor_java_rmi_remote_codebase : java_malicious cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an RMI loader with an HTTP class codebase setting."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1105"
        false_positive_guardrail = "Verify the codebase allowlist and runtime configuration; distributed Java systems may use remote classes."
    strings:
        $signal_0 = "java.rmi.server.codebase" ascii nocase
        $signal_1 = "java/rmi/server/RMIClassLoader" ascii nocase
        $signal_1_dot = "java.rmi.server.RMIClassLoader" ascii nocase
        $signal_2 = "http://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and $signal_0 and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_commons_invoker : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Commons Collections invocation transformer with runtime execution markers."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the full object graph and deserialization boundary; dependency bundles can contain all markers."
    strings:
        $signal_0 = "org/apache/commons/collections/functors/InvokerTransformer" ascii nocase
        $signal_0_dot = "org.apache.commons.collections.functors.InvokerTransformer" ascii nocase
        $signal_1 = "java/lang/Runtime" ascii nocase
        $signal_1_dot = "java.lang.Runtime" ascii nocase
        $signal_2 = "exec" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_commons4_chain : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Commons Collections 4 transformer chain with template instantiation."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the serialized graph and input provenance; library archives may include these APIs."
    strings:
        $signal_0 = "org/apache/commons/collections4/functors/ChainedTransformer" ascii nocase
        $signal_0_dot = "org.apache.commons.collections4.functors.ChainedTransformer" ascii nocase
        $signal_1 = "InstantiateTransformer" ascii nocase
        $signal_2 = "newTransformer" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and $signal_1 and $signal_2
}

rule vigor_java_deser_beanutils_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a BeanUtils comparator with executable-template property access."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect comparator state and template bytecodes; normal XML-processing bundles may match."
    strings:
        $signal_0 = "org/apache/commons/beanutils/BeanComparator" ascii nocase
        $signal_0_dot = "org.apache.commons.beanutils.BeanComparator" ascii nocase
        $signal_1 = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii nocase
        $signal_1_dot = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii nocase
        $signal_2 = "outputProperties" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_template_bytecodes : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates executable XML templates with bytecode state and transformer construction."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Validate template provenance and object graph; XML engines legitimately embed template implementations."
    strings:
        $signal_0 = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii nocase
        $signal_0_dot = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii nocase
        $signal_1 = "_bytecodes" ascii nocase
        $signal_2 = "newTransformer" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and $signal_1 and $signal_2
}

rule vigor_java_deser_groovy_process : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Groovy closure adapter with process construction and startup."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect invocation paths and serialized closures; approved Groovy automation can launch processes."
    strings:
        $signal_0 = "org/codehaus/groovy/runtime/ConvertedClosure" ascii nocase
        $signal_0_dot = "org.codehaus.groovy.runtime.ConvertedClosure" ascii nocase
        $signal_1 = "java/lang/ProcessBuilder" ascii nocase
        $signal_1_dot = "java.lang.ProcessBuilder" ascii nocase
        $signal_2 = "start" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_spring_method_type : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring method-invocation type provider with executable XML templates."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the complete graph and Spring version; dependency archives may expose these names without a gadget."
    strings:
        $signal_0 = "org/springframework/core/SerializableTypeWrapper$MethodInvokeTypeProvider" ascii nocase
        $signal_0_dot = "org.springframework.core.SerializableTypeWrapper$MethodInvokeTypeProvider" ascii nocase
        $signal_1 = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii nocase
        $signal_1_dot = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii nocase
        $signal_2 = "newTransformer" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_rome_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Rome property wrapper with executable XML-template property access."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect wrapper properties and template state; feed-processing dependencies can contain these types."
    strings:
        $signal_0 = "com/rometools/rome/feed/impl/ToStringBean" ascii nocase
        $signal_0_dot = "com.rometools.rome.feed.impl.ToStringBean" ascii nocase
        $signal_1 = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii nocase
        $signal_1_dot = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii nocase
        $signal_2 = "getOutputProperties" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_xstream_event_process : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates XStream with a bean event handler and process-construction type."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Verify type permissions and input trust; static archive co-occurrence does not prove a reachable gadget."
    strings:
        $signal_0 = "com/thoughtworks/xstream/XStream" ascii nocase
        $signal_0_dot = "com.thoughtworks.xstream.XStream" ascii nocase
        $signal_1 = "java/beans/EventHandler" ascii nocase
        $signal_1_dot = "java.beans.EventHandler" ascii nocase
        $signal_2 = "java/lang/ProcessBuilder" ascii nocase
        $signal_2_dot = "java.lang.ProcessBuilder" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and ($signal_2 or $signal_2_dot)
}

rule vigor_java_yaml_remote_script_engine : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a YAML constructor with remote script-engine class loading."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check safe-constructor settings and the actual YAML input; approved plugin frameworks can use these classes."
    strings:
        $signal_0 = "org/yaml/snakeyaml/Yaml" ascii nocase
        $signal_0_dot = "org.yaml.snakeyaml.Yaml" ascii nocase
        $signal_1 = "javax/script/ScriptEngineManager" ascii nocase
        $signal_1_dot = "javax.script.ScriptEngineManager" ascii nocase
        $signal_2 = "java/net/URLClassLoader" ascii nocase
        $signal_2_dot = "java.net.URLClassLoader" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and ($signal_2 or $signal_2_dot)
}

rule vigor_java_remote_loader_process : java_malicious cross_platform attack_t1105 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an HTTP class-loading capability with process construction."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1105"
        false_positive_guardrail = "Inspect the remote class URL, signatures, and process arguments; plugin managers may be dual use."
    strings:
        $signal_0 = "java/net/URLClassLoader" ascii nocase
        $signal_0_dot = "java.net.URLClassLoader" ascii nocase
        $signal_1 = "java/lang/ProcessBuilder" ascii nocase
        $signal_1_dot = "java.lang.ProcessBuilder" ascii nocase
        $signal_2 = "http://" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member)) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and $signal_2
}

rule vigor_java_deser_lazy_map_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a management exception wrapper with a tied lazy-map gadget structure."
        date = "2026-12-03"
        version = "2.1"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Validate the serialized graph and dependency versions; bundled libraries can contain these names without exploitation."
    strings:
        $signal_0 = "javax/management/BadAttributeValueExpException" ascii nocase
        $signal_0_dot = "javax.management.BadAttributeValueExpException" ascii nocase
        $signal_1 = "org/apache/commons/collections/keyvalue/TiedMapEntry" ascii nocase
        $signal_1_dot = "org.apache.commons.collections.keyvalue.TiedMapEntry" ascii nocase
        $signal_2 = "org/apache/commons/collections/map/LazyMap" ascii nocase
        $signal_2_dot = "org.apache.commons.collections.map.LazyMap" ascii nocase
        $class_header = { CA FE BA BE }
        $jar_header = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
        $serialized_header = { AC ED 00 05 }
    condition:
        ($class_header at 0 or ($jar_header at 0 and $class_member) or $serialized_header at 0) and ($signal_0 or $signal_0_dot) and ($signal_1 or $signal_1_dot) and ($signal_2 or $signal_2_dot)
}

// Iteration-eight correlated signatures; review the contextual guardrails.

rule vigor_java_deser_commons_invoker_chain : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Commons Collections transformation chain with reflective method invocation."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Confirm whether deserialization of untrusted data is reachable; test fixtures and compatibility code may contain these classes."
    strings:
        $signal_0 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.TransformedMap" ascii wide nocase
        $signal_2 = "java.lang.reflect.Method.invoke" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_commons_comparator_queue : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a Commons BeanUtils comparator with a priority-queue deserialization path."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Inspect deserialization boundaries and library versions; application tests may serialize comparator objects."
    strings:
        $signal_0 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_1 = "java.util.PriorityQueue" ascii wide nocase
        $signal_2 = "java.lang.Comparable.compareTo" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_spring_advisor_proxy : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Spring advisor proxy serialization with reflective invocation descriptors."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Review object-input filters and the source of serialized objects; Spring proxy classes are also used by ordinary applications."
    strings:
        $signal_0 = "org.springframework.aop.framework.AdvisedSupport" ascii wide nocase
        $signal_1 = "org.springframework.aop.framework.JdkDynamicAopProxy" ascii wide nocase
        $signal_2 = "java.lang.reflect.InvocationHandler" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_c3p0_reference_factory : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a serialized c3p0 data source with reference-factory resolution indicators."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Check c3p0 version, naming configuration, and deserialization filters; pooled data-source objects may be legitimate."
    strings:
        $signal_0 = "com.mchange.v2.c3p0.impl.PoolBackedDataSourceBase" ascii wide nocase
        $signal_1 = "javax.naming.Referenceable" ascii wide nocase
        $signal_2 = "com.mchange.v2.naming.ReferenceIndirector" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_groovy_closure_transform : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Groovy closure coercion with method-pointer and reflection descriptors."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Determine whether serialized Groovy closures cross a trust boundary; build tools can use these runtime types."
    strings:
        $signal_0 = "org.codehaus.groovy.runtime.ConvertedClosure" ascii wide nocase
        $signal_1 = "org.codehaus.groovy.runtime.MethodClosure" ascii wide nocase
        $signal_2 = "java.lang.reflect.Proxy.newProxyInstance" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_rome_equals_bean : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Rome object-bean wrappers with equality and hash invocation descriptors."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Inspect accepted serialized feed objects and dependency versions; feed-processing tests may include Rome classes."
    strings:
        $signal_0 = "com.sun.syndication.feed.impl.ObjectBean" ascii wide nocase
        $signal_1 = "com.sun.syndication.feed.impl.EqualsBean" ascii wide nocase
        $signal_2 = "java.lang.Object.hashCode" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_xalan_templates_define : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Xalan template implementation metadata with translet class definition."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Review serialized transformer handling and allow-listed types; XSLT tooling can use these classes legitimately."
    strings:
        $signal_0 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet" ascii wide nocase
        $signal_2 = "defineTransletClasses" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_jackson_default_typing : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs Jackson polymorphic typing configuration with typed object reconstruction."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Check polymorphic type allow-lists and input trust; Jackson applications commonly use readValue without unsafe typing."
    strings:
        $signal_0 = "com.fasterxml.jackson.databind.ObjectMapper.enableDefaultTyping" ascii wide nocase
        $signal_1 = "com.fasterxml.jackson.databind.jsontype.impl.AsPropertyTypeDeserializer" ascii wide nocase
        $signal_2 = "com.fasterxml.jackson.databind.ObjectMapper.readValue" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_fastjson_auto_type : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Fastjson automatic type selection with object deserialization methods."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Verify Fastjson version and auto-type policy; parsers may retain compatibility references to this option."
    strings:
        $signal_0 = "com.alibaba.fastjson.parser.ParserConfig.setAutoTypeSupport" ascii wide nocase
        $signal_1 = "com.alibaba.fastjson.JSON.parseObject" ascii wide nocase
        $signal_2 = "com.alibaba.fastjson.parser.Feature.SupportAutoType" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_snake_yaml_constructor : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs a permissive YAML constructor with Java object-instantiation indicators."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Inspect constructor choice, allowed classes, and untrusted YAML inputs; YAML libraries are common dependencies."
    strings:
        $signal_0 = "org.yaml.snakeyaml.constructor.Constructor" ascii wide nocase
        $signal_1 = "org.yaml.snakeyaml.Yaml.load" ascii wide nocase
        $signal_2 = "java.beans.EventHandler" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_hessian_custom_read : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Hessian object reconstruction with custom read-object dispatch."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Review Hessian endpoints and custom deserializers; ordinary RPC implementations use these classes."
    strings:
        $signal_0 = "com.caucho.hessian.io.JavaDeserializer" ascii wide nocase
        $signal_1 = "com.caucho.hessian.io.AbstractHessianInput" ascii wide nocase
        $signal_2 = "readObject" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

rule vigor_java_deser_jboss_marshalled_value : java_malicious cross_platform attack_t1059_007 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Pairs JBoss marshalled-value handling with Java object-stream reconstruction."
        date = "2026-12-03"
        version = "2.4"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1059.007"
        false_positive_guardrail = "Verify JBoss version and remote object trust; application-server compatibility layers can contain these classes."
    strings:
        $signal_0 = "org.jboss.util.StandaloneServer" ascii wide nocase
        $signal_1 = "org.jboss.invocation.MarshalledValue" ascii wide nocase
        $signal_2 = "java.io.ObjectInputStream.readObject" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and $signal_0 and $signal_1 and $signal_2
}

// Iteration-nine correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc4_traxfilter_instantiate : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections4 instantiator with TrAXFilter construction and template bytecode state."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the serialized graph, input trust, and library versions; XSLT and dependency test archives can include these descriptors without exploitable deserialization."
    strings:
        $signal_0 = "org.apache.commons.collections4.functors.InstantiateTransformer" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/functors/InstantiateTransformer" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.trax.TrAXFilter" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TrAXFilter" ascii wide nocase
        $signal_2 = "_bytecodes" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_cc_lazy_tied_entry : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a lazy-map tied entry with an invocation transformer."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check object-input filters and map state; library bundles and compatibility tests may contain all three classes. Co-occurrence does not establish a connected gadget graph."
    strings:
        $signal_0 = "org.apache.commons.collections.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/map/LazyMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_priority_transformer : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections4 transforming comparator and invocation transformer with a priority queue."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review queue comparator state and deserialization trust; normal comparator libraries and regression tests can contain these names. Confirm reachability before exploitation claims."
    strings:
        $signal_0 = "org.apache.commons.collections4.comparators.TransformingComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/comparators/TransformingComparator" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.functors.InvokerTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/functors/InvokerTransformer" ascii wide nocase
        $signal_2 = "java.util.PriorityQueue" ascii wide nocase
        $signal_2_class = "java/util/PriorityQueue" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_rome_tostring_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Rome string wrapper with a property-access bean and executable XML templates."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect wrapper targets and untrusted object boundaries; feed-processing dependency archives can include these classes. Byte matches alone do not show invocation."
    strings:
        $signal_0 = "com.sun.syndication.feed.impl.ToStringBean" ascii wide nocase
        $signal_0_class = "com/sun/syndication/feed/impl/ToStringBean" ascii wide nocase
        $signal_1 = "com.sun.syndication.feed.impl.ObjectBean" ascii wide nocase
        $signal_1_class = "com/sun/syndication/feed/impl/ObjectBean" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_vaadin_property_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Vaadin property access with nested XML template properties."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check serialized property paths and Vaadin version; application UI bundles may carry these dependencies. Determine whether untrusted object reconstruction is actually reachable."
    strings:
        $signal_0 = "com.vaadin.data.util.PropertysetItem" ascii wide nocase
        $signal_0_class = "com/vaadin/data/util/PropertysetItem" ascii wide nocase
        $signal_1 = "com.vaadin.data.util.NestedMethodProperty" ascii wide nocase
        $signal_1_class = "com/vaadin/data/util/NestedMethodProperty" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_click_column_comparator : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Click column comparator with priority-queue reconstruction and XML templates."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review comparator target state and object-input filters; UI dependency archives and serializer tests can contain these classes without a viable exploit graph."
    strings:
        $signal_0 = "org.apache.click.control.Column$ColumnComparator" ascii wide nocase
        $signal_0_class = "org/apache/click/control/Column$ColumnComparator" ascii wide nocase
        $signal_1 = "java.util.PriorityQueue" ascii wide nocase
        $signal_1_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_bsh_comparator_handler : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a BeanShell invocation handler and namespace with priority-queue reconstruction."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the proxy handler and reconstructed script namespace; embedded scripting and test harnesses may contain these types. Confirm the source and trust of serialized input."
    strings:
        $signal_0 = "bsh.XThis$Handler" ascii wide nocase
        $signal_0_class = "bsh/XThis$Handler" ascii wide nocase
        $signal_1 = "bsh.NameSpace" ascii wide nocase
        $signal_1_class = "bsh/NameSpace" ascii wide nocase
        $signal_2 = "java.util.PriorityQueue" ascii wide nocase
        $signal_2_class = "java/util/PriorityQueue" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk_eventhandler_process : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JavaBeans event handler with process construction and XML decoding."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the XML decoder input and event-handler target; JavaBeans development and UI tests may include the same classes. No object graph or process is evaluated here."
    strings:
        $signal_0 = "java.beans.EventHandler" ascii wide nocase
        $signal_0_class = "java/beans/EventHandler" ascii wide nocase
        $signal_1 = "java.lang.ProcessBuilder" ascii wide nocase
        $signal_1_class = "java/lang/ProcessBuilder" ascii wide nocase
        $signal_2 = "java.beans.XMLDecoder" ascii wide nocase
        $signal_2_class = "java/beans/XMLDecoder" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_jta_jndi : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Spring JTA reconstruction with user-transaction naming and JNDI lookup."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Validate transaction-manager serialized state and naming policy; enterprise transaction configurations legitimately use JNDI. Static names do not establish remote resolution."
    strings:
        $signal_0 = "org.springframework.transaction.jta.JtaTransactionManager" ascii wide nocase
        $signal_0_class = "org/springframework/transaction/jta/JtaTransactionManager" ascii wide nocase
        $signal_1 = "userTransactionName" ascii wide nocase
        $signal_2 = "javax.naming.InitialContext" ascii wide nocase
        $signal_2_class = "javax/naming/InitialContext" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_myfaces_value_expression : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a MyFaces value-expression wrapper with a composite expression resolver."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect expression contents, input provenance, and framework version; server-side rendering libraries may contain these descriptors as ordinary dependencies."
    strings:
        $signal_0 = "org.apache.myfaces.view.facelets.el.ValueExpressionMethodExpression" ascii wide nocase
        $signal_0_class = "org/apache/myfaces/view/facelets/el/ValueExpressionMethodExpression" ascii wide nocase
        $signal_1 = "javax.el.CompositeELResolver" ascii wide nocase
        $signal_1_class = "javax/el/CompositeELResolver" ascii wide nocase
        $signal_2 = "javax.el.ValueExpression" ascii wide nocase
        $signal_2_class = "javax/el/ValueExpression" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_fileupload_disk_item : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a serialized FileUpload disk item with deferred output and repository state."
        date = "2026-12-03"
        version = "2.5"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check upload repository paths and deserialization policy; legitimate file-upload implementations use these classes. Matching bytes alone do not demonstrate arbitrary file creation."
    strings:
        $signal_0 = "org.apache.commons.fileupload.disk.DiskFileItem" ascii wide nocase
        $signal_0_class = "org/apache/commons/fileupload/disk/DiskFileItem" ascii wide nocase
        $signal_1 = "org.apache.commons.io.output.DeferredFileOutputStream" ascii wide nocase
        $signal_1_class = "org/apache/commons/io/output/DeferredFileOutputStream" ascii wide nocase
        $signal_2 = "repository" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

// Iteration-ten correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc4_treebag_invocation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections4 tree bag with a transforming comparator and invocation transformer."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect comparator state and input filters; dependency bundles and collection tests can contain these types. Static descriptors do not establish a connected deserialization gadget graph."
    strings:
        $signal_0 = "org.apache.commons.collections4.bag.TreeBag" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/bag/TreeBag" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.comparators.TransformingComparator" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/comparators/TransformingComparator" ascii wide nocase
        $signal_2 = "org.apache.commons.collections4.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections4/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc3_defaulted_tied_entry : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a defaulted map and tied entry with an invocation transformer."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the reconstructed map and transformer configuration; authorized serializer regression suites can contain these classes. Verify untrusted input reachability before claiming exploitation."
    strings:
        $signal_0 = "org.apache.commons.collections.map.DefaultedMap" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/map/DefaultedMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_beanutils_queue_outputproperties : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a BeanComparator with priority-queue reconstruction and output-properties selection."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect comparator property values and queue elements; enterprise libraries and serializer tests may contain all observations. A static match does not show a template target or method invocation."
    strings:
        $signal_0 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/beanutils/BeanComparator" ascii wide nocase
        $signal_1 = "java.util.PriorityQueue" ascii wide nocase
        $signal_1_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_2 = "outputProperties" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_spring_hot_swap_xstring : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring hot-swap target with XString comparison and XML templates."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check target-source state, comparison flow, and deserialization boundaries; dependency archives can contain these classes without a usable chain. No graph reconstruction is performed."
    strings:
        $signal_0 = "org.springframework.aop.target.HotSwappableTargetSource" ascii wide nocase
        $signal_0_class = "org/springframework/aop/target/HotSwappableTargetSource" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xpath.internal.objects.XString" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xpath/internal/objects/XString" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_swing_lazyvalue_uiddefaults : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Swing lazy-value reconstruction with UIDefaults and method selection state."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review lazy-value target classes and arguments; desktop look-and-feel libraries legitimately use UIDefaults. Descriptor matches alone do not demonstrate unsafe deserialization or execution."
    strings:
        $signal_0 = "javax.swing.UIDefaults$ProxyLazyValue" ascii wide nocase
        $signal_0_class = "javax/swing/UIDefaults$ProxyLazyValue" ascii wide nocase
        $signal_1 = "javax.swing.MultiUIDefaults" ascii wide nocase
        $signal_1_class = "javax/swing/MultiUIDefaults" ascii wide nocase
        $signal_2 = "methodName" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_rhino_nativejava_adapter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Rhino native Java wrappers with adapter state and member reflection."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect adapter state and the provenance of serialized script objects; embedded JavaScript runtimes can ship these classes together. Static bytes do not establish a viable gadget chain."
    strings:
        $signal_0 = "org.mozilla.javascript.NativeJavaObject" ascii wide nocase
        $signal_0_class = "org/mozilla/javascript/NativeJavaObject" ascii wide nocase
        $signal_1 = "org.mozilla.javascript.JavaAdapter" ascii wide nocase
        $signal_1_class = "org/mozilla/javascript/JavaAdapter" ascii wide nocase
        $signal_2 = "org.mozilla.javascript.MemberBox" ascii wide nocase
        $signal_2_class = "org/mozilla/javascript/MemberBox" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_batik_triplyindexed_table : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Batik document and indexed-table state with XML template targets."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect indexed-table keys and actual deserialization paths; SVG dependency archives and security test cases may contain these descriptors. Co-occurrence does not validate object references."
    strings:
        $signal_0 = "org.apache.batik.dom.AbstractDocument" ascii wide nocase
        $signal_0_class = "org/apache/batik/dom/AbstractDocument" ascii wide nocase
        $signal_1 = "org.apache.batik.util.TriplyIndexedTable" ascii wide nocase
        $signal_1_class = "org/apache/batik/util/TriplyIndexedTable" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_wicket_diskfile_repository : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Wicket disk upload items with deferred output and repository state."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check repository destinations, version, and object-input policy; legitimate upload implementations use these types. A descriptor match does not establish arbitrary file creation."
    strings:
        $signal_0 = "org.apache.wicket.util.upload.DiskFileItem" ascii wide nocase
        $signal_0_class = "org/apache/wicket/util/upload/DiskFileItem" ascii wide nocase
        $signal_1 = "org.apache.wicket.util.io.DeferredFileOutputStream" ascii wide nocase
        $signal_1_class = "org/apache/wicket/util/io/DeferredFileOutputStream" ascii wide nocase
        $signal_2 = "repository" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_c3p0_serialized_reference : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a serialized C3P0 reference with factory class and remote factory location state."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Verify reference contents, allowed factories, and naming restrictions; connection-pool configuration may legitimately include reference metadata. No remote lookup is attempted by this rule."
    strings:
        $signal_0 = "com.mchange.v2.naming.ReferenceIndirector$ReferenceSerialized" ascii wide nocase
        $signal_0_class = "com/mchange/v2/naming/ReferenceIndirector$ReferenceSerialized" ascii wide nocase
        $signal_1 = "factoryClassName" ascii wide nocase
        $signal_2 = "factoryClassLocation" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and $signal_2
}

rule vigor_java_deser_aspectj_cache_write : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an AspectJ cache map with lazy-map invocation and filesystem write state."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect cache destinations and reconstructed map entries; weaving tools and test archives may contain these classes. Matching bytes do not prove a file write or connected object graph."
    strings:
        $signal_0 = "org.aspectj.weaver.tools.cache.SimpleCache$StoreableCachingMap" ascii wide nocase
        $signal_0_class = "org/aspectj/weaver/tools/cache/SimpleCache$StoreableCachingMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/map/LazyMap" ascii wide nocase
        $signal_2 = "java.io.FileOutputStream" ascii wide nocase
        $signal_2_class = "java/io/FileOutputStream" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jython_pyfunction_reconstruction : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Jython function reconstruction with bytecode and string-map state."
        date = "2026-12-04"
        version = "2.6"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review reconstructed code objects, library versions, and input trust; embedded Jython and serialization tests can include these types. Static descriptors do not prove script execution."
    strings:
        $signal_0 = "org.python.core.PyFunction" ascii wide nocase
        $signal_0_class = "org/python/core/PyFunction" ascii wide nocase
        $signal_1 = "org.python.core.PyBytecode" ascii wide nocase
        $signal_1_class = "org/python/core/PyBytecode" ascii wide nocase
        $signal_2 = "org.python.core.PyStringMap" ascii wide nocase
        $signal_2_class = "org/python/core/PyStringMap" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

// Iteration-eleven correlated signatures; review the contextual guardrails.

rule vigor_java_deser_rometools_equals_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates modern Rome bean wrappers with an XML template implementation."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect wrapper targets and deserialization filters; dependency archives and serializer tests can contain these descriptors. Static co-occurrence does not prove a connected or exploitable gadget graph."
    strings:
        $signal_0 = "com.rometools.rome.feed.impl.EqualsBean" ascii wide nocase
        $signal_0_class = "com/rometools/rome/feed/impl/EqualsBean" ascii wide nocase
        $signal_1 = "com.rometools.rome.feed.impl.ToStringBean" ascii wide nocase
        $signal_1_class = "com/rometools/rome/feed/impl/ToStringBean" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_factory_traxfilter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections4 instantiation factory and transformer with a TrAX filter target."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review factory arguments, transformer state, and input provenance; normal dependency bundles can ship these classes. No object references or constructor execution are established by this byte signature."
    strings:
        $signal_0 = "org.apache.commons.collections4.functors.InstantiateFactory" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/functors/InstantiateFactory" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.functors.FactoryTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/functors/FactoryTransformer" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TrAXFilter" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TrAXFilter" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc3_instantiate_traxfilter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections3 instantiation chain with a TrAX filter target."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect chain elements and the instantiated class under the actual library version; security tests may include these descriptors. A raw match cannot validate untrusted deserialization or object connectivity."
    strings:
        $signal_0 = "org.apache.commons.collections.functors.InstantiateTransformer" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/functors/InstantiateTransformer" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.functors.ChainedTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/functors/ChainedTransformer" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TrAXFilter" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TrAXFilter" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_coherence_extractor_runtime : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Coherence extractor comparison with reflection and a runtime target."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect extractor method names, queue contents, and input filters; Coherence applications legitimately use extraction APIs. These descriptors do not establish a viable invocation chain or process execution."
    strings:
        $signal_0 = "com.tangosol.util.comparator.ExtractorComparator" ascii wide nocase
        $signal_0_class = "com/tangosol/util/comparator/ExtractorComparator" ascii wide nocase
        $signal_1 = "com.tangosol.util.extractor.ReflectionExtractor" ascii wide nocase
        $signal_1_class = "com/tangosol/util/extractor/ReflectionExtractor" ascii wide nocase
        $signal_2 = "java.lang.Runtime" ascii wide nocase
        $signal_2_class = "java/lang/Runtime" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_coherence_limitfilter_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Coherence filter and chained extraction state with a JMX exception wrapper."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check filter comparator state, exception contents, and Java version; diagnostic archives can contain all three types. Descriptor matches do not reconstruct a gadget graph or demonstrate exploitability."
    strings:
        $signal_0 = "com.tangosol.util.filter.LimitFilter" ascii wide nocase
        $signal_0_class = "com/tangosol/util/filter/LimitFilter" ascii wide nocase
        $signal_1 = "com.tangosol.util.extractor.ChainedExtractor" ascii wide nocase
        $signal_1_class = "com/tangosol/util/extractor/ChainedExtractor" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_xstream_eventhandler_treeset : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an event-handler proxy, process-construction type, and ordered-set reconstruction."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review XStream type permissions, handler targets, and comparator reconstruction; test archives may quote these types. Co-occurrence alone does not establish XML parsing, untrusted input, or command execution."
    strings:
        $signal_0 = "java.beans.EventHandler" ascii wide nocase
        $signal_0_class = "java/beans/EventHandler" ascii wide nocase
        $signal_1 = "java.lang.ProcessBuilder" ascii wide nocase
        $signal_1_class = "java/lang/ProcessBuilder" ascii wide nocase
        $signal_2 = "java.util.TreeSet" ascii wide nocase
        $signal_2_class = "java/util/TreeSet" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_hibernate_typedvalue_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Hibernate component access and typed-value state with an XML template implementation."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect component getters, Hibernate version, and deserialization boundaries; enterprise dependency bundles can include these classes. A byte match does not establish reachable getters or an executable object graph."
    strings:
        $signal_0 = "org.hibernate.tuple.component.PojoComponentTuplizer" ascii wide nocase
        $signal_0_class = "org/hibernate/tuple/component/PojoComponentTuplizer" ascii wide nocase
        $signal_1 = "org.hibernate.engine.spi.TypedValue" ascii wide nocase
        $signal_1_class = "org/hibernate/engine/spi/TypedValue" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jackson_pojonode_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Jackson POJO wrapper with a template target and JMX exception container."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review wrapped values, Java and Jackson versions, and input filters; dependency and regression archives can contain these classes. Static presence does not prove a connected getter invocation chain."
    strings:
        $signal_0 = "com.fasterxml.jackson.databind.node.POJONode" ascii wide nocase
        $signal_0_class = "com/fasterxml/jackson/databind/node/POJONode" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_jndi_advisor_lookup : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring bean-factory advisor with a JNDI bean factory and LDAP scheme."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect advisor bean names, naming configuration, and input provenance; enterprise naming integrations can contain these strings. A scheme and descriptors do not demonstrate a remote lookup or usable gadget."
    strings:
        $signal_0 = "org.springframework.aop.support.DefaultBeanFactoryPointcutAdvisor" ascii wide nocase
        $signal_0_class = "org/springframework/aop/support/DefaultBeanFactoryPointcutAdvisor" ascii wide nocase
        $signal_1 = "org.springframework.jndi.support.SimpleJndiBeanFactory" ascii wide nocase
        $signal_1_class = "org/springframework/jndi/support/SimpleJndiBeanFactory" ascii wide nocase
        $signal_2 = "ldap://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_groovy_closure_processbuilder : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Groovy closure conversion and method-pointer state with a process-construction type."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review closure owners, target methods, and serialized input trust; build tooling may legitimately ship these classes. Static descriptors do not establish closure invocation or any launched process."
    strings:
        $signal_0 = "org.codehaus.groovy.runtime.ConvertedClosure" ascii wide nocase
        $signal_0_class = "org/codehaus/groovy/runtime/ConvertedClosure" ascii wide nocase
        $signal_1 = "org.codehaus.groovy.runtime.MethodClosure" ascii wide nocase
        $signal_1_class = "org/codehaus/groovy/runtime/MethodClosure" ascii wide nocase
        $signal_2 = "java.lang.ProcessBuilder" ascii wide nocase
        $signal_2_class = "java/lang/ProcessBuilder" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_annotation_transformed_invoker : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates annotation-handler reconstruction with a transformed map and invocation transformer."
        date = "2026-12-04"
        version = "2.7"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check annotation member values, transformer configuration, and patched runtime behavior; authorized tests may contain these descriptors. No graph reconstruction or exploitability determination is performed."
    strings:
        $signal_0 = "sun.reflect.annotation.AnnotationInvocationHandler" ascii wide nocase
        $signal_0_class = "sun/reflect/annotation/AnnotationInvocationHandler" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.TransformedMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/map/TransformedMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

// Iteration-thirteen correlated signatures; review the contextual guardrails.

rule vigor_java_deser_groovy_methodclosure_convertedclosure : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Groovy closure reconstruction with a method pointer and converted closure descriptor."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect serialized state, closure targets, and input reachability; Groovy applications and dependency archives may contain these descriptors. Their presence alone does not establish a usable deserialization chain."
    strings:
        $signal_0 = "org.codehaus.groovy.runtime.MethodClosure" ascii wide nocase
        $signal_0_class = "org/codehaus/groovy/runtime/MethodClosure" ascii wide nocase
        $signal_1 = "org.codehaus.groovy.runtime.ConvertedClosure" ascii wide nocase
        $signal_1_class = "org/codehaus/groovy/runtime/ConvertedClosure" ascii wide nocase
        $signal_2 = "org.codehaus.groovy.runtime.ConversionHandler" ascii wide nocase
        $signal_2_class = "org/codehaus/groovy/runtime/ConversionHandler" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk_annotation_invocationhandler : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates annotation invocation handling with proxy map state and a runtime transformer type."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review proxy interfaces, handler contents, library version, and object-input filters; framework tests can include these classes. Static descriptors do not establish invocation or unsafe input processing."
    strings:
        $signal_0 = "sun.reflect.annotation.AnnotationInvocationHandler" ascii wide nocase
        $signal_0_class = "sun/reflect/annotation/AnnotationInvocationHandler" ascii wide nocase
        $signal_1 = "java.lang.reflect.Proxy" ascii wide nocase
        $signal_1_class = "java/lang/reflect/Proxy" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.ChainedTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/ChainedTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_rome_objectbean_tostringbean : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates ROME object wrappers with a bean rendering path and template implementation descriptor."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect wrapper state and reachable rendering methods; feed libraries and regression archives may contain these types. Co-occurring class names do not prove a connected gadget graph."
    strings:
        $signal_0 = "com.rometools.rome.feed.impl.ObjectBean" ascii wide nocase
        $signal_0_class = "com/rometools/rome/feed/impl/ObjectBean" ascii wide nocase
        $signal_1 = "com.rometools.rome.feed.impl.ToStringBean" ascii wide nocase
        $signal_1_class = "com/rometools/rome/feed/impl/ToStringBean" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_beanshell_interpreter_bshmethod : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates BeanShell interpreter state with a method wrapper and scriptable object descriptor."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check interpreter configuration, serialized object reachability, and application input filters; embedded scripting runtimes may include these classes. Static matches do not demonstrate script evaluation."
    strings:
        $signal_0 = "bsh.Interpreter" ascii wide nocase
        $signal_0_class = "bsh/Interpreter" ascii wide nocase
        $signal_1 = "bsh.BshMethod" ascii wide nocase
        $signal_1_class = "bsh/BshMethod" ascii wide nocase
        $signal_2 = "bsh.XThis" ascii wide nocase
        $signal_2_class = "bsh/XThis" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jython_priorityqueue_function : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates priority-queue reconstruction with Jython function and bytecode descriptors."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review reconstructed code objects, runtime version, and input trust; embedded Jython distributions and tests may include these types. The rule does not establish that a function was reconstructed or run."
    strings:
        $signal_0 = "java.util.PriorityQueue" ascii wide nocase
        $signal_0_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_1 = "org.python.core.PyFunction" ascii wide nocase
        $signal_1_class = "org/python/core/PyFunction" ascii wide nocase
        $signal_2 = "org.python.core.PyBytecode" ascii wide nocase
        $signal_2_class = "org/python/core/PyBytecode" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_mozilla_rhino_nativefunction : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Rhino native function state with scriptable object and member reflection descriptors."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object state and any deserialization boundary; browser tooling and embedded JavaScript runtimes may ship these classes. Co-occurrence is not evidence of an executable object graph."
    strings:
        $signal_0 = "org.mozilla.javascript.NativeFunction" ascii wide nocase
        $signal_0_class = "org/mozilla/javascript/NativeFunction" ascii wide nocase
        $signal_1 = "org.mozilla.javascript.ScriptableObject" ascii wide nocase
        $signal_1_class = "org/mozilla/javascript/ScriptableObject" ascii wide nocase
        $signal_2 = "org.mozilla.javascript.MemberBox" ascii wide nocase
        $signal_2_class = "org/mozilla/javascript/MemberBox" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_c3p0_indirector_reference_factory : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates C3P0 serialized reference state with factory naming and JNDI object descriptors."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Verify allowed factories, naming restrictions, and reference contents; connection-pool libraries may include these descriptors. The signature performs no lookup and does not prove remote resolution."
    strings:
        $signal_0 = "com.mchange.v2.naming.ReferenceIndirector" ascii wide nocase
        $signal_0_class = "com/mchange/v2/naming/ReferenceIndirector" ascii wide nocase
        $signal_1 = "factoryClassLocation" ascii wide nocase
        $signal_2 = "javax.naming.Reference" ascii wide nocase
        $signal_2_class = "javax/naming/Reference" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_advised_support_targetsource : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Spring proxy state with an advised support object and hot-swappable target descriptor."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review proxy interfaces, target state, and input filtering; Spring applications may legitimately bundle these classes. Static names do not establish deserialization or method dispatch."
    strings:
        $signal_0 = "org.springframework.aop.framework.AdvisedSupport" ascii wide nocase
        $signal_0_class = "org/springframework/aop/framework/AdvisedSupport" ascii wide nocase
        $signal_1 = "org.springframework.aop.target.HotSwappableTargetSource" ascii wide nocase
        $signal_1_class = "org/springframework/aop/target/HotSwappableTargetSource" ascii wide nocase
        $signal_2 = "org.springframework.aop.framework.JdkDynamicAopProxy" ascii wide nocase
        $signal_2_class = "org/springframework/aop/framework/JdkDynamicAopProxy" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk_priorityqueue_comparator_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a priority queue comparator with a transform-capable library class and template descriptor."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect comparator properties, queue contents, and the deserialization path; application libraries may bundle these types. A descriptor match does not validate a connected execution chain."
    strings:
        $signal_0 = "java.util.PriorityQueue" ascii wide nocase
        $signal_0_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_1 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_1_class = "org/apache/commons/beanutils/BeanComparator" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_collections_hashtable_lazymap : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Hashtable reconstruction with Commons Collections lazy-map and chained-transformer descriptors."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect colliding map keys, transformer state, library version, and input filtering; dependency archives can include these types. Their presence does not establish a connected deserialization gadget graph."
    strings:
        $signal_0 = "java.util.Hashtable" ascii wide nocase
        $signal_0_class = "java/util/Hashtable" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/map/LazyMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.ChainedTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/ChainedTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_wicket_upload_diskitem_repository : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Wicket upload item reconstruction with deferred storage and repository metadata."
        date = "2026-12-04"
        version = "2.8"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect upload configuration, storage paths, and object-input controls; Wicket deployments may include these classes. Static type strings do not establish an arbitrary file write."
    strings:
        $signal_0 = "org.apache.wicket.util.upload.DiskFileItem" ascii wide nocase
        $signal_0_class = "org/apache/wicket/util/upload/DiskFileItem" ascii wide nocase
        $signal_1 = "org.apache.wicket.util.io.DeferredFileOutputStream" ascii wide nocase
        $signal_1_class = "org/apache/wicket/util/io/DeferredFileOutputStream" ascii wide nocase
        $signal_2 = "org.apache.wicket.util.upload.FileUploadBase" ascii wide nocase
        $signal_2_class = "org/apache/wicket/util/upload/FileUploadBase" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

// Iteration-fifteen correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc4_treemap_traxfilter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a sorted map, a Collections 4 transforming comparator, and an XSLT filter type."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the TreeMap comparator state and TrAXFilter construction path, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "java.util.TreeMap" ascii wide nocase
        $signal_0_class = "java/util/TreeMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.comparators.TransformingComparator" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/comparators/TransformingComparator" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TrAXFilter" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TrAXFilter" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc3_factory_traxfilter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections 3 instantiation factory, factory transformer, and XSLT filter type."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the Collections 3 factory arguments and transformer invocation, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.apache.commons.collections.functors.InstantiateFactory" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/functors/InstantiateFactory" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.functors.FactoryTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/functors/FactoryTransformer" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TrAXFilter" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TrAXFilter" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk7_linkedhashset_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a linked hash set, annotation invocation handler, and internal XML templates."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the set contents, annotation-handler state, and template provenance, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "java.util.LinkedHashSet" ascii wide nocase
        $signal_0_class = "java/util/LinkedHashSet" ascii wide nocase
        $signal_1 = "sun.reflect.annotation.AnnotationInvocationHandler" ascii wide nocase
        $signal_1_class = "sun/reflect/annotation/AnnotationInvocationHandler" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk8_beancontext_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates bean-context deserialization, an annotation handler, and internal XML templates."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the bean-context serialization order and annotation-handler references, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "java.beans.beancontext.BeanContextSupport" ascii wide nocase
        $signal_0_class = "java/beans/beancontext/BeanContextSupport" ascii wide nocase
        $signal_1 = "sun.reflect.annotation.AnnotationInvocationHandler" ascii wide nocase
        $signal_1_class = "sun/reflect/annotation/AnnotationInvocationHandler" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jboss_interceptor_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a JBoss interceptor handler, interceptor metadata, and internal XML templates."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the interceptor metadata and the target template callback, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.jboss.interceptor.proxy.InterceptorMethodHandler" ascii wide nocase
        $signal_0_class = "org/jboss/interceptor/proxy/InterceptorMethodHandler" ascii wide nocase
        $signal_1 = "org.jboss.interceptor.reader.SimpleInterceptorMetadata" ascii wide nocase
        $signal_1_class = "org/jboss/interceptor/reader/SimpleInterceptorMetadata" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_objectfactory_typeprovider : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring serialized type provider, object-factory proxy, and XML templates."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the serialized Spring type provider and delegated object-factory method, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.springframework.core.SerializableTypeWrapper$MethodInvokeTypeProvider" ascii wide nocase
        $signal_0_class = "org/springframework/core/SerializableTypeWrapper$MethodInvokeTypeProvider" ascii wide nocase
        $signal_1 = "org.springframework.beans.factory.support.AutowireUtils$ObjectFactoryDelegatingInvocationHandler" ascii wide nocase
        $signal_1_class = "org/springframework/beans/factory/support/AutowireUtils$ObjectFactoryDelegatingInvocationHandler" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_hibernate_gettermethod_typedvalue : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Hibernate reflective getter, typed value, and executable-template implementation."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the Hibernate getter target and typed-value hash invocation, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.hibernate.property.access.spi.GetterMethodImpl" ascii wide nocase
        $signal_0_class = "org/hibernate/property/access/spi/GetterMethodImpl" ascii wide nocase
        $signal_1 = "org.hibernate.engine.spi.TypedValue" ascii wide nocase
        $signal_1_class = "org/hibernate/engine/spi/TypedValue" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_c3p0_jndi_pool_source : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a C3P0 JNDI-forwarding data source, naming state, and LDAP scheme."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the C3P0 data-source naming state and resolved LDAP endpoint, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "com.mchange.v2.c3p0.JndiRefForwardingDataSource" ascii wide nocase
        $signal_0_class = "com/mchange/v2/c3p0/JndiRefForwardingDataSource" ascii wide nocase
        $signal_1 = "jndiName" ascii wide nocase
        $signal_2 = "ldap://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and $signal_2
}

rule vigor_java_deser_coherence_mvel_sortedbag : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Coherence sorted bag, MVEL extractor, and process-construction type."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the Coherence comparator expression and process-construction arguments, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "com.tangosol.util.SortedBag" ascii wide nocase
        $signal_0_class = "com/tangosol/util/SortedBag" ascii wide nocase
        $signal_1 = "com.tangosol.coherence.rest.util.extractor.MvelExtractor" ascii wide nocase
        $signal_1_class = "com/tangosol/coherence/rest/util/extractor/MvelExtractor" ascii wide nocase
        $signal_2 = "java.lang.ProcessBuilder" ascii wide nocase
        $signal_2_class = "java/lang/ProcessBuilder" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_external_xalan_beancomparator : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates external Xalan templates, a BeanUtils comparator, and template-property access."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the external Xalan template state and BeanUtils property selector, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.apache.xalan.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_0_class = "org/apache/xalan/xsltc/trax/TemplatesImpl" ascii wide nocase
        $signal_1 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_1_class = "org/apache/commons/beanutils/BeanComparator" ascii wide nocase
        $signal_2 = "outputProperties" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_beanutils2_queue_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a BeanUtils 2 comparator, priority queue, and internal XML templates."
        date = "2026-12-05"
        version = "2.9"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the BeanUtils 2 queue comparator and the template receiver, dependency versions, and the trust boundary before deserialization; normal dependency archives and security tests can contain these classes. Static names do not establish an object graph or a reachable gadget."
    strings:
        $signal_0 = "org.apache.commons.beanutils2.BeanComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/beanutils2/BeanComparator" ascii wide nocase
        $signal_1 = "java.util.PriorityQueue" ascii wide nocase
        $signal_1_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

// Iteration-seventeen correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc3_exception_chained_entry : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a management exception wrapper, Collections 3 tied entry, and transformer chain."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the exception value, tied-entry references, and transformer arguments before deserialization; dependency bundles and security tests can include all three types. Names alone do not establish the object graph, vulnerable runtime, or a reachable gadget."
    strings:
        $signal_0 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_0_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.ChainedTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/ChainedTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_lazy_entry_instantiation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Collections 4 lazy-map entries with an instantiation transformer."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the Collections 4 map factory, tied key, and constructor target against the library version and input trust boundary; normal libraries or tests may contain these names. Static co-occurrence does not establish a serialized gadget or execution."
    strings:
        $signal_0 = "org.apache.commons.collections4.map.LazyMap" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/map/LazyMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_2 = "org.apache.commons.collections4.functors.InstantiateTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections4/functors/InstantiateTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_flatmap_lazy_invocation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Collections 4 flat-map storage, lazy transformation, and reflective invocation."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect flat-map entry equality, lazy-map factory state, and the invoked method; dependency archives and approved serialization tests can contain these classes. Verify versions and the full object graph because string evidence does not prove exploitation."
    strings:
        $signal_0 = "org.apache.commons.collections4.map.Flat3Map" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/map/Flat3Map" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/map/LazyMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections4.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections4/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_fastjson_array_templates_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Fastjson array wrapper, internal XML templates, and a management exception."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the Fastjson wrapper contents, template bytecode provenance, exception state, and runtime versions; normal XML/JSON bundles and research tools can match. Names alone do not establish deserialization reachability or a valid gadget chain."
    strings:
        $signal_0 = "com.alibaba.fastjson.JSONArray" ascii wide nocase
        $signal_0_class = "com/alibaba/fastjson/JSONArray" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_fastjson2_array_templates_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Fastjson 2 array wrapper, internal XML templates, and a management exception."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check Fastjson 2 wrapper behavior, serialized template state, exception callbacks, and dependency versions; dependency bundles and security tests may contain these types. Static names do not establish a reachable callback, exploitability, or malicious intent."
    strings:
        $signal_0 = "com.alibaba.fastjson2.JSONArray" ascii wide nocase
        $signal_0_class = "com/alibaba/fastjson2/JSONArray" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_external_xpath_hotswap_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates external XPath string conversion, a Spring swappable target, and a management exception."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review equality and string-conversion callbacks across the external XPath value, Spring target, and exception state; application bundles can contain these names. Verify object references and runtime versions before attributing deserialization abuse."
    strings:
        $signal_0 = "org.apache.xpath.objects.XString" ascii wide nocase
        $signal_0_class = "org/apache/xpath/objects/XString" ascii wide nocase
        $signal_1 = "org.springframework.aop.target.HotSwappableTargetSource" ascii wide nocase
        $signal_1_class = "org/springframework/aop/target/HotSwappableTargetSource" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_hibernate_legacy_getter_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates legacy Hibernate getter and typed-value types with internal XML templates."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the legacy Hibernate getter method, typed-value hash behavior, and template provenance; dependency archives and migration tools can contain these classes. Matching names do not prove a serialized reference graph, vulnerable version, or execution."
    strings:
        $signal_0 = "org.hibernate.property.BasicPropertyAccessor$BasicGetter" ascii wide nocase
        $signal_0_class = "org/hibernate/property/BasicPropertyAccessor$BasicGetter" ascii wide nocase
        $signal_1 = "org.hibernate.engine.TypedValue" ascii wide nocase
        $signal_1_class = "org/hibernate/engine/TypedValue" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_resin_qname_continuation_reference : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Resin qualified-name handling, a continuation directory context, and a naming reference."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the Resin QName context and naming-reference factory destination with runtime JNDI restrictions; normal naming-service dependencies and security tests can include these names. Static co-occurrence does not prove a reachable lookup or gadget."
    strings:
        $signal_0 = "com.caucho.naming.QName" ascii wide nocase
        $signal_0_class = "com/caucho/naming/QName" ascii wide nocase
        $signal_1 = "javax.naming.spi.ContinuationDirContext" ascii wide nocase
        $signal_1_class = "javax/naming/spi/ContinuationDirContext" ascii wide nocase
        $signal_2 = "javax.naming.Reference" ascii wide nocase
        $signal_2_class = "javax/naming/Reference" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_xbean_binding_reference_exception : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an XBean read-only naming binding, naming reference, and management exception."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the XBean binding context, reference factory location, and exception conversion path; dependency bundles and authorized research may contain these names. Input trust, runtime restrictions, and actual object references determine gadget reachability."
    strings:
        $signal_0 = "org.apache.xbean.naming.context.ContextUtil$ReadOnlyBinding" ascii wide nocase
        $signal_0_class = "org/apache/xbean/naming/context/ContextUtil$ReadOnlyBinding" ascii wide nocase
        $signal_1 = "javax.naming.Reference" ascii wide nocase
        $signal_1_class = "javax/naming/Reference" ascii wide nocase
        $signal_2 = "javax.management.BadAttributeValueExpException" ascii wide nocase
        $signal_2_class = "javax/management/BadAttributeValueExpException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_coherence_universal_queue_process : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Coherence universal extractor, priority queue, and process-construction type."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the Coherence extractor selector, queue comparator, and process arguments against the deserialization trust boundary; application bundles may include these types. Co-occurrence does not establish a linked graph or an invoked process constructor."
    strings:
        $signal_0 = "com.tangosol.util.extractor.UniversalExtractor" ascii wide nocase
        $signal_0_class = "com/tangosol/util/extractor/UniversalExtractor" ascii wide nocase
        $signal_1 = "java.util.PriorityQueue" ascii wide nocase
        $signal_1_class = "java/util/PriorityQueue" ascii wide nocase
        $signal_2 = "java.lang.ProcessBuilder" ascii wide nocase
        $signal_2_class = "java/lang/ProcessBuilder" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_configuration2_jndi_ldap : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Commons Configuration 2 JNDI configuration, a naming context, and an LDAP scheme."
        date = "2026-12-05"
        version = "2.10"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the configuration object construction path, LDAP endpoint trust, and runtime naming restrictions; legitimate directory configuration and dependency archives can contain these observations. Matching names do not establish unsafe deserialization or remote code loading."
    strings:
        $signal_0 = "org.apache.commons.configuration2.JNDIConfiguration" ascii wide nocase
        $signal_0_class = "org/apache/commons/configuration2/JNDIConfiguration" ascii wide nocase
        $signal_1 = "javax.naming.InitialContext" ascii wide nocase
        $signal_1_class = "javax/naming/InitialContext" ascii wide nocase
        $signal_2 = "ldap://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

// Iteration-nineteen correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc3_hashset_tied_invoker : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates HashSet reconstruction with a Collections 3 tied entry and reflective transformer."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect set hash reconstruction, tied-entry ownership, and transformer arguments against the actual library version; dependency archives and serialization tests may contain these types. Names alone do not establish a connected gadget graph or reachable invocation."
    strings:
        $signal_0 = "java.util.HashSet" ascii wide nocase
        $signal_0_class = "java/util/HashSet" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_treebag_instantiation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Collections 4 sorted bag, transforming comparator, and constructor transformer."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review sorted-bag comparator state and the constructor target before deserialization; normal Collections 4 libraries and tests can contain all three descriptors. Verify the version, object references, and input boundary before treating the combination as an executable gadget."
    strings:
        $signal_0 = "org.apache.commons.collections4.bag.TreeBag" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/bag/TreeBag" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.comparators.TransformingComparator" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/comparators/TransformingComparator" ascii wide nocase
        $signal_2 = "org.apache.commons.collections4.functors.InstantiateTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections4/functors/InstantiateTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_aspectj_cache_constant_factory : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an AspectJ cache map with lazy-map reconstruction and a constant transformer."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect cache paths, lazy-map ownership, and constant values for a connected write path; AspectJ tooling and dependency tests can include these classes. Descriptor co-occurrence does not establish a filesystem operation, exploitable version, or malicious intent."
    strings:
        $signal_0 = "org.aspectj.weaver.tools.cache.SimpleCache$StoreableCachingMap" ascii wide nocase
        $signal_0_class = "org/aspectj/weaver/tools/cache/SimpleCache$StoreableCachingMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/map/LazyMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.ConstantTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/ConstantTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jython_bytecode_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Jython bytecode descriptor, instruction-state field, and Python object reconstruction."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect Jython bytecode state, object references, interpreter permissions, and untrusted input reachability; complete Jython distributions naturally contain these names. Static observations do not prove valid instructions, automatic execution, or a working deserialization gadget."
    strings:
        $signal_0 = "org.python.core.PyBytecode" ascii wide nocase
        $signal_0_class = "org/python/core/PyBytecode" ascii wide nocase
        $signal_1 = "co_code" ascii wide nocase
        $signal_2 = "org.python.core.PyObject" ascii wide nocase
        $signal_2_class = "org/python/core/PyObject" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_propertypath_jndi_factory : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Spring property-path reconstruction with a JNDI bean factory and an LDAP scheme."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the property path, bean-factory binding, remote endpoint, and deserialization filters; legitimate Spring directory integration can contain these observations. Names and an LDAP scheme do not establish a lookup, remote code loading, or an exploitable object graph."
    strings:
        $signal_0 = "org.springframework.beans.factory.config.PropertyPathFactoryBean" ascii wide nocase
        $signal_0_class = "org/springframework/beans/factory/config/PropertyPathFactoryBean" ascii wide nocase
        $signal_1 = "org.springframework.jndi.support.SimpleJndiBeanFactory" ascii wide nocase
        $signal_1_class = "org/springframework/jndi/support/SimpleJndiBeanFactory" ascii wide nocase
        $signal_2 = "ldap://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_spring_shareable_jndi_resources : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring JNDI bean factory, shareable-resource state, and an RMI scheme."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect shareable-resource names, factory configuration, endpoint trust, and object-input policy; approved Spring applications can configure remote resources. Static co-occurrence does not establish a reachable naming lookup, remote object construction, or malicious intent."
    strings:
        $signal_0 = "org.springframework.jndi.support.SimpleJndiBeanFactory" ascii wide nocase
        $signal_0_class = "org/springframework/jndi/support/SimpleJndiBeanFactory" ascii wide nocase
        $signal_1 = "shareableResources" ascii wide nocase
        $signal_2 = "rmi://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and $signal_1 and $signal_2
}

rule vigor_java_deser_xbean_writable_reference_binding : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an XBean writable naming context, binding descriptor, and naming reference."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review binding ownership, naming context state, reference factory, and deserialization entry point; normal XBean dependency bundles can contain these types. Confirm actual reference resolution and runtime controls because names alone do not prove a connected gadget."
    strings:
        $signal_0 = "org.apache.xbean.naming.context.WritableContext" ascii wide nocase
        $signal_0_class = "org/apache/xbean/naming/context/WritableContext" ascii wide nocase
        $signal_1 = "org.apache.xbean.naming.context.ContextUtil$ReadOnlyBinding" ascii wide nocase
        $signal_1_class = "org/apache/xbean/naming/context/ContextUtil$ReadOnlyBinding" ascii wide nocase
        $signal_2 = "javax.naming.Reference" ascii wide nocase
        $signal_2_class = "javax/naming/Reference" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_resin_qname_xstring_continuation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Resin qualified-name reconstruction with XPath string coercion and a continuation exception."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect qualified-name comparison, continuation state, and naming environment against the runtime version; server distributions and serialization tests may contain these descriptors. Co-occurrence does not prove a naming operation, connected object graph, or code execution."
    strings:
        $signal_0 = "com.caucho.naming.QName" ascii wide nocase
        $signal_0_class = "com/caucho/naming/QName" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xpath.internal.objects.XString" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xpath/internal/objects/XString" ascii wide nocase
        $signal_2 = "javax.naming.CannotProceedException" ascii wide nocase
        $signal_2_class = "javax/naming/CannotProceedException" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_rhino_nativeerror_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Rhino native-error reconstruction, a Java wrapper, and executable-template state."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect Rhino error getters, wrapped Java objects, template state, and input permissions; scripting distributions and approved tests may include these types. Type strings do not establish executable bytecodes, a connected getter chain, or an exploitable runtime."
    strings:
        $signal_0 = "org.mozilla.javascript.NativeError" ascii wide nocase
        $signal_0_class = "org/mozilla/javascript/NativeError" ascii wide nocase
        $signal_1 = "org.mozilla.javascript.NativeJavaObject" ascii wide nocase
        $signal_1_class = "org/mozilla/javascript/NativeJavaObject" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_configuration1_jndi_rmi : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates legacy Commons Configuration JNDI state with an initial context and an RMI scheme."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review the Configuration library version, JNDI prefix, endpoint, and deserialization policy; approved applications may use RMI-backed configuration. Matching descriptors do not establish a naming lookup, remote class loading, or a working deserialization gadget."
    strings:
        $signal_0 = "org.apache.commons.configuration.JNDIConfiguration" ascii wide nocase
        $signal_0_class = "org/apache/commons/configuration/JNDIConfiguration" ascii wide nocase
        $signal_1 = "javax.naming.InitialContext" ascii wide nocase
        $signal_1_class = "javax/naming/InitialContext" ascii wide nocase
        $signal_2 = "rmi://" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_fileupload_dfosfile_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Commons FileUpload disk item with deferred output and its serialized file state."
        date = "2026-12-05"
        version = "2.11"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect the deferred file path, upload item state, temporary-directory policy, and library version; upload libraries and recovery tests may include these fields. Raw descriptors do not establish a writable destination, a connected object graph, or an arbitrary file write."
    strings:
        $signal_0 = "org.apache.commons.fileupload.disk.DiskFileItem" ascii wide nocase
        $signal_0_class = "org/apache/commons/fileupload/disk/DiskFileItem" ascii wide nocase
        $signal_1 = "org.apache.commons.io.output.DeferredFileOutputStream" ascii wide nocase
        $signal_1_class = "org/apache/commons/io/output/DeferredFileOutputStream" ascii wide nocase
        $signal_2 = "dfosFile" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

// Iteration-twenty-one correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc4_priority_queue_transformer : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a priority queue with a transforming comparator and constructor transformer descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect comparator state, queue reconstruction, and object references against the library version; dependencies and tests can contain these classes. Descriptor co-occurrence alone does not prove a reachable gadget chain."
    strings:
        $signal_0 = "org.apache.commons.collections4.comparators.TransformingComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/comparators/TransformingComparator" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.functors.InstantiateTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/functors/InstantiateTransformer" ascii wide nocase
        $signal_2 = "java.util.PriorityQueue" ascii wide nocase
        $signal_2_class = "java/util/PriorityQueue" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc3_lazy_map_chained_transformer : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a lazy map with a chained transformer and reflective invocation descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review map access paths and transformer contents in the actual serialized graph; legacy libraries and test corpora may contain these names. Confirm the input boundary and library version before inferring invocation."
    strings:
        $signal_0 = "org.apache.commons.collections.map.LazyMap" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/map/LazyMap" ascii wide nocase
        $signal_1 = "org.apache.commons.collections.functors.ChainedTransformer" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections/functors/ChainedTransformer" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_beans_expression_evaluator : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a bean comparator with an expression evaluator and serialized comparator state."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Check comparator properties, queue ordering, and graph reachability; application dependencies may include these classes. Static type names do not establish deserialization exposure or execution."
    strings:
        $signal_0 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/beanutils/BeanComparator" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xpath.internal.objects.XString" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xpath/internal/objects/XString" ascii wide nocase
        $signal_2 = "java.util.PriorityQueue" ascii wide nocase
        $signal_2_class = "java/util/PriorityQueue" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_spring_property_path_factory : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a Spring property-path factory with a method resolver and serializable bean reference."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect bean definitions, factory arguments, and deployment configuration; Spring libraries commonly ship these types. Their presence does not establish attacker-controlled configuration or a connected lookup path."
    strings:
        $signal_0 = "org.springframework.beans.factory.config.PropertyPathFactoryBean" ascii wide nocase
        $signal_0_class = "org/springframework/beans/factory/config/PropertyPathFactoryBean" ascii wide nocase
        $signal_1 = "org.springframework.beans.factory.config.MethodInvokingFactoryBean" ascii wide nocase
        $signal_1_class = "org/springframework/beans/factory/config/MethodInvokingFactoryBean" ascii wide nocase
        $signal_2 = "org.springframework.jndi.JndiObjectFactoryBean" ascii wide nocase
        $signal_2_class = "org/springframework/jndi/JndiObjectFactoryBean" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_groovy_method_closure_proxy : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Groovy closure invocation state with a method closure and proxy adapter descriptor."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review closure targets, adapter ownership, and deserialization call paths; Groovy and Spring dependencies may contain these descriptors. Confirm graph connectivity and untrusted input exposure before assigning incident severity."
    strings:
        $signal_0 = "org.codehaus.groovy.runtime.MethodClosure" ascii wide nocase
        $signal_0_class = "org/codehaus/groovy/runtime/MethodClosure" ascii wide nocase
        $signal_1 = "org.codehaus.groovy.runtime.ConvertedClosure" ascii wide nocase
        $signal_1_class = "org/codehaus/groovy/runtime/ConvertedClosure" ascii wide nocase
        $signal_2 = "org.springframework.core.SerializableTypeWrapper" ascii wide nocase
        $signal_2_class = "org/springframework/core/SerializableTypeWrapper" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jdk_annotation_handler_map : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates an annotation invocation handler with a map-backed entry and serialized set reconstruction."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect handler member values and collection reconstruction in the serialized graph; JDK-oriented tests may reference these types. A descriptor match does not prove a valid object graph or reachable method call."
    strings:
        $signal_0 = "sun.reflect.annotation.AnnotationInvocationHandler" ascii wide nocase
        $signal_0_class = "sun/reflect/annotation/AnnotationInvocationHandler" ascii wide nocase
        $signal_1 = "java.util.LinkedHashMap" ascii wide nocase
        $signal_1_class = "java/util/LinkedHashMap" ascii wide nocase
        $signal_2 = "java.util.HashSet" ascii wide nocase
        $signal_2_class = "java/util/HashSet" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jruby_proxy_invocation_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a proxy invocation handler with JRuby runtime method state and a serialized proxy descriptor."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review proxy interfaces, invocation targets, and runtime version; JRuby packages and compatibility tests may include these names. Confirm actual serialized references and the deserialization boundary."
    strings:
        $signal_0 = "org.jruby.javasupport.proxy.JavaInvocationHandler" ascii wide nocase
        $signal_0_class = "org/jruby/javasupport/proxy/JavaInvocationHandler" ascii wide nocase
        $signal_1 = "org.jruby.RubyProc" ascii wide nocase
        $signal_1_class = "org/jruby/RubyProc" ascii wide nocase
        $signal_2 = "java.lang.reflect.Proxy" ascii wide nocase
        $signal_2_class = "java/lang/reflect/Proxy" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_xalan_templates_translet_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Xalan templates with a translet class and transformer factory descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect template bytecode references, translet state, and XML transformation configuration; JDK libraries and tests can contain these types. Names alone do not establish an instantiated or reachable translet."
    strings:
        $signal_0 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_0_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $signal_1 = "com.sun.org.apache.xalan.internal.xsltc.runtime.AbstractTranslet" ascii wide nocase
        $signal_1_class = "com/sun/org/apache/xalan/internal/xsltc/runtime/AbstractTranslet" ascii wide nocase
        $signal_2 = "javax.xml.transform.TransformerFactory" ascii wide nocase
        $signal_2_class = "javax/xml/transform/TransformerFactory" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jython_pyfunction_proxy_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Jython function state with a proxy handler and Java method adapter descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review function code ownership and proxy invocation flow; Jython runtimes and compatibility fixtures may include these classes. Verify object references and input provenance before inferring execution."
    strings:
        $signal_0 = "org.python.core.PyFunction" ascii wide nocase
        $signal_0_class = "org/python/core/PyFunction" ascii wide nocase
        $signal_1 = "org.python.core.PyCode" ascii wide nocase
        $signal_1_class = "org/python/core/PyCode" ascii wide nocase
        $signal_2 = "org.python.core.PyReflectedFunction" ascii wide nocase
        $signal_2_class = "org/python/core/PyReflectedFunction" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_rhino_native_error_script_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Rhino native error state with script runtime and Java adapter descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect script objects, adapter targets, and deserialization hooks; Rhino distributions and tests can contain these names. Descriptor co-occurrence does not prove a reachable script evaluation path."
    strings:
        $signal_0 = "org.mozilla.javascript.NativeError" ascii wide nocase
        $signal_0_class = "org/mozilla/javascript/NativeError" ascii wide nocase
        $signal_1 = "org.mozilla.javascript.Context" ascii wide nocase
        $signal_1_class = "org/mozilla/javascript/Context" ascii wide nocase
        $signal_2 = "org.mozilla.javascript.MemberBox" ascii wide nocase
        $signal_2_class = "org/mozilla/javascript/MemberBox" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_c3p0_reference_indirector_state : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates c3p0 reference indirection with a pooled data source and naming reference descriptors."
        date = "2026-12-05"
        version = "2.12"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Review serialized reference contents, pool configuration, and naming resolution policy; c3p0 dependencies may contain all three types. Validate reachable lookup behavior and deserialization exposure."
    strings:
        $signal_0 = "com.mchange.v2.naming.ReferenceIndirector" ascii wide nocase
        $signal_0_class = "com/mchange/v2/naming/ReferenceIndirector" ascii wide nocase
        $signal_1 = "com.mchange.v2.c3p0.PoolBackedDataSource" ascii wide nocase
        $signal_1_class = "com/mchange/v2/c3p0/PoolBackedDataSource" ascii wide nocase
        $signal_2 = "javax.naming.Reference" ascii wide nocase
        $signal_2_class = "javax/naming/Reference" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

// Iteration-twenty-three correlated signatures; review the contextual guardrails.

rule vigor_java_deser_cc3_hashtable_defaulted_invocation : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates DefaultedMap reconstruction with a hashtable and reflective transformer."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for DefaultedMap reconstruction with a hashtable and reflective transformer. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "org.apache.commons.collections.map.DefaultedMap" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections/map/DefaultedMap" ascii wide nocase
        $signal_1 = "java.util.Hashtable" ascii wide nocase
        $signal_1_class = "java/util/Hashtable" ascii wide nocase
        $signal_2 = "org.apache.commons.collections.functors.InvokerTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections/functors/InvokerTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_cc4_tied_lazy_chained : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Collections4 tied-entry, lazy-map and chained-transformer state."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Collections4 tied-entry, lazy-map and chained-transformer state. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "org.apache.commons.collections4.keyvalue.TiedMapEntry" ascii wide nocase
        $signal_0_class = "org/apache/commons/collections4/keyvalue/TiedMapEntry" ascii wide nocase
        $signal_1 = "org.apache.commons.collections4.map.LazyMap" ascii wide nocase
        $signal_1_class = "org/apache/commons/collections4/map/LazyMap" ascii wide nocase
        $signal_2 = "org.apache.commons.collections4.functors.ChainedTransformer" ascii wide nocase
        $signal_2_class = "org/apache/commons/collections4/functors/ChainedTransformer" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_beanutils_treemap_templates : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates a sorted-map bean comparator with Xalan template state."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for a sorted-map bean comparator with Xalan template state. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "org.apache.commons.beanutils.BeanComparator" ascii wide nocase
        $signal_0_class = "org/apache/commons/beanutils/BeanComparator" ascii wide nocase
        $signal_1 = "java.util.TreeMap" ascii wide nocase
        $signal_1_class = "java/util/TreeMap" ascii wide nocase
        $signal_2 = "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl" ascii wide nocase
        $signal_2_class = "com/sun/org/apache/xalan/internal/xsltc/trax/TemplatesImpl" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_rome_equalsbean_rowset : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates legacy ROME getter traversal with a JDBC rowset data source."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for legacy ROME getter traversal with a JDBC rowset data source. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "com.sun.syndication.feed.impl.EqualsBean" ascii wide nocase
        $signal_0_class = "com/sun/syndication/feed/impl/EqualsBean" ascii wide nocase
        $signal_1 = "com.sun.rowset.JdbcRowSetImpl" ascii wide nocase
        $signal_1_class = "com/sun/rowset/JdbcRowSetImpl" ascii wide nocase
        $signal_2 = "dataSourceName" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_rometools_tostring_rowset : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates ROME Tools string conversion with a JDBC rowset data source."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for ROME Tools string conversion with a JDBC rowset data source. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "com.rometools.rome.feed.impl.ToStringBean" ascii wide nocase
        $signal_0_class = "com/rometools/rome/feed/impl/ToStringBean" ascii wide nocase
        $signal_1 = "com.sun.rowset.JdbcRowSetImpl" ascii wide nocase
        $signal_1_class = "com/sun/rowset/JdbcRowSetImpl" ascii wide nocase
        $signal_2 = "dataSourceName" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_spring_methodinvoking_runtime : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Spring method-invoking factory state referencing the runtime class."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Spring method-invoking factory state referencing the runtime class. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "org.springframework.beans.factory.config.MethodInvokingFactoryBean" ascii wide nocase
        $signal_0_class = "org/springframework/beans/factory/config/MethodInvokingFactoryBean" ascii wide nocase
        $signal_1 = "java.lang.Runtime" ascii wide nocase
        $signal_1_class = "java/lang/Runtime" ascii wide nocase
        $signal_2 = "targetMethod" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}

rule vigor_java_deser_coherence_topn_partialresult : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Coherence aggregation state with chained extraction and comparison."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Coherence aggregation state with chained extraction and comparison. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "com.tangosol.util.extractor.ChainedExtractor" ascii wide nocase
        $signal_0_class = "com/tangosol/util/extractor/ChainedExtractor" ascii wide nocase
        $signal_1 = "com.tangosol.util.comparator.ExtractorComparator" ascii wide nocase
        $signal_1_class = "com/tangosol/util/comparator/ExtractorComparator" ascii wide nocase
        $signal_2 = "com.tangosol.util.aggregator.TopNAggregator$PartialResult" ascii wide nocase
        $signal_2_class = "com/tangosol/util/aggregator/TopNAggregator$PartialResult" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_coherence_attributeholder_filter : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Coherence attribute-holder state with filter and reflective extraction."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Coherence attribute-holder state with filter and reflective extraction. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "com.tangosol.coherence.servlet.AttributeHolder" ascii wide nocase
        $signal_0_class = "com/tangosol/coherence/servlet/AttributeHolder" ascii wide nocase
        $signal_1 = "com.tangosol.util.filter.LimitFilter" ascii wide nocase
        $signal_1_class = "com/tangosol/util/filter/LimitFilter" ascii wide nocase
        $signal_2 = "com.tangosol.util.extractor.ReflectionExtractor" ascii wide nocase
        $signal_2_class = "com/tangosol/util/extractor/ReflectionExtractor" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_beanshell_proxy_comparator : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates BeanShell proxy handling with interpreter state and a comparator."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for BeanShell proxy handling with interpreter state and a comparator. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "bsh.XThis$Handler" ascii wide nocase
        $signal_0_class = "bsh/XThis$Handler" ascii wide nocase
        $signal_1 = "bsh.This" ascii wide nocase
        $signal_1_class = "bsh/This" ascii wide nocase
        $signal_2 = "java.util.Comparator" ascii wide nocase
        $signal_2_class = "java/util/Comparator" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_jython_pymethod_proxy_bytecode : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Jython method and bytecode state with a dynamic proxy."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Jython method and bytecode state with a dynamic proxy. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "org.python.core.PyMethod" ascii wide nocase
        $signal_0_class = "org/python/core/PyMethod" ascii wide nocase
        $signal_1 = "org.python.core.PyBytecode" ascii wide nocase
        $signal_1_class = "org/python/core/PyBytecode" ascii wide nocase
        $signal_2 = "java.lang.reflect.Proxy" ascii wide nocase
        $signal_2_class = "java/lang/reflect/Proxy" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and ($signal_2 or $signal_2_class)
}

rule vigor_java_deser_vaadin_nested_property_rowset : java_malicious cross_platform attack_t1203 {
    meta:
        author = "Vigor Rulepack Studio"
        description = "Correlates Vaadin nested-property access with a JDBC rowset data source."
        date = "2026-12-06"
        version = "2.13"
        severity = "high"
        severity_weight = 75
        category = "java_malicious"
        mitre_attack = "T1203"
        false_positive_guardrail = "Inspect object references, reconstruction callbacks, library versions, and reachable methods for Vaadin nested-property access with a JDBC rowset data source. Legitimate dependencies and serialization tests may contain these descriptors; co-occurrence is a review indicator and does not prove a working gadget chain."
    strings:
        $signal_0 = "com.vaadin.data.util.NestedMethodProperty" ascii wide nocase
        $signal_0_class = "com/vaadin/data/util/NestedMethodProperty" ascii wide nocase
        $signal_1 = "com.sun.rowset.JdbcRowSetImpl" ascii wide nocase
        $signal_1_class = "com/sun/rowset/JdbcRowSetImpl" ascii wide nocase
        $signal_2 = "dataSourceName" ascii wide nocase
        $class = { CA FE BA BE }
        $serialized = { AC ED 00 05 }
        $jar = { 50 4B 03 04 }
        $class_member = ".class" ascii nocase
    condition:
        ($class at 0 or $serialized at 0 or ($jar at 0 and $class_member)) and ($signal_0 or $signal_0_class) and ($signal_1 or $signal_1_class) and $signal_2
}
