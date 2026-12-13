use super::*;
use crate::parsers::test_support::{ZipEntry, zip};

#[derive(Default)]
struct PoolBuilder {
    entries: Vec<Vec<u8>>,
}

impl PoolBuilder {
    fn utf8(&mut self, text: &str) -> u16 {
        let bytes = text.as_bytes();
        let mut entry = vec![1];
        entry.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        entry.extend_from_slice(bytes);
        self.push(entry)
    }

    fn class(&mut self, name: &str) -> u16 {
        let name = self.utf8(name);
        let mut entry = vec![7];
        entry.extend_from_slice(&name.to_be_bytes());
        self.push(entry)
    }

    fn method_ref(&mut self, owner: &str, name: &str) -> u16 {
        let class = self.class(owner);
        let name_index = self.utf8(name);
        let descriptor = self.utf8("()V");
        let mut nat = vec![12];
        nat.extend_from_slice(&name_index.to_be_bytes());
        nat.extend_from_slice(&descriptor.to_be_bytes());
        let nat = self.push(nat);
        let mut method = vec![10];
        method.extend_from_slice(&class.to_be_bytes());
        method.extend_from_slice(&nat.to_be_bytes());
        self.push(method)
    }

    fn string(&mut self, value: &str) {
        let utf8 = self.utf8(value);
        let mut entry = vec![8];
        entry.extend_from_slice(&utf8.to_be_bytes());
        self.push(entry);
    }

    fn push(&mut self, entry: Vec<u8>) -> u16 {
        self.entries.push(entry);
        self.entries.len() as u16
    }

    fn class_file(self) -> Vec<u8> {
        self.class_file_with_code(&[0xb1])
    }

    fn class_file_with_code(mut self, code: &[u8]) -> Vec<u8> {
        let this = self.class("fixture/Probe");
        let parent = self.class("java/lang/Object");
        let main_name = self.utf8("main");
        let descriptor = self.utf8("()V");
        let code_name = self.utf8("Code");
        let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&61u16.to_be_bytes());
        bytes.extend_from_slice(&((self.entries.len() + 1) as u16).to_be_bytes());
        for entry in self.entries {
            bytes.extend_from_slice(&entry);
        }
        bytes.extend_from_slice(&0x0021u16.to_be_bytes()); // public + super
        bytes.extend_from_slice(&this.to_be_bytes());
        bytes.extend_from_slice(&parent.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        bytes.extend_from_slice(&0u16.to_be_bytes()); // fields
        bytes.extend_from_slice(&1u16.to_be_bytes()); // methods
        bytes.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
        bytes.extend_from_slice(&main_name.to_be_bytes());
        bytes.extend_from_slice(&descriptor.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&code_name.to_be_bytes());
        bytes.extend_from_slice(&(12u32 + code.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes()); // stack
        bytes.extend_from_slice(&0u16.to_be_bytes()); // locals
        bytes.extend_from_slice(&(code.len() as u32).to_be_bytes());
        bytes.extend_from_slice(code);
        bytes.extend_from_slice(&0u16.to_be_bytes()); // exception handlers
        bytes.extend_from_slice(&0u16.to_be_bytes()); // nested attributes
        bytes.extend_from_slice(&0u16.to_be_bytes()); // class attributes
        bytes
    }
}

fn decoded(encoded: &[u8]) -> String {
    encoded
        .iter()
        .map(|value| char::from(value ^ 0x5a))
        .collect()
}

fn benign_class() -> Vec<u8> {
    PoolBuilder::default().class_file()
}

fn suspicious_class() -> Vec<u8> {
    let mut pool = PoolBuilder::default();
    for (owner, method) in [
        (
            &[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
            ][..],
            &[63, 34, 63, 57][..],
        ),
        (
            &[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 10, 40, 53, 57, 63, 41, 41, 24, 47, 51,
                54, 62, 63, 40,
            ][..],
            &[102, 51, 52, 51, 46, 100][..],
        ),
        (
            &[
                48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59,
                62, 63, 40,
            ][..],
            &[102, 51, 52, 51, 46, 100][..],
        ),
        (
            &[
                48, 59, 44, 59, 34, 117, 41, 57, 40, 51, 42, 46, 117, 9, 57, 40, 51, 42, 46, 31,
                52, 61, 51, 52, 63, 23, 59, 52, 59, 61, 63, 40,
            ][..],
            &[61, 63, 46, 31, 52, 61, 51, 52, 63, 24, 35, 20, 59, 55, 63][..],
        ),
        (
            &[48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41][..],
            &[60, 53, 40, 20, 59, 55, 63][..],
        ),
        (
            &[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
                46, 50, 53, 62,
            ][..],
            &[51, 52, 44, 53, 49, 63][..],
        ),
        (
            &[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
                40,
            ][..],
            &[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41][..],
        ),
        (
            &[
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55,
            ][..],
            &[40, 63, 59, 62, 21, 56, 48, 63, 57, 46][..],
        ),
        (
            &[
                48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 19, 52, 51, 46, 51, 59, 54,
                25, 53, 52, 46, 63, 34, 46,
            ][..],
            &[54, 53, 53, 49, 47, 42][..],
        ),
    ] {
        pool.method_ref(&decoded(owner), &decoded(method));
    }
    pool.string(&decoded(&[54, 62, 59, 42, 96, 117, 117]));
    pool.class_file()
}

#[test]
fn parses_class_header_methods_attributes_and_clean_metadata() {
    let bytes = benign_class();
    let analysis = JavaAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(analysis.major_version, 61);
    assert_eq!(analysis.minor_version, 0);
    assert_eq!(analysis.class_name, "fixture/Probe");
    assert_eq!(analysis.super_name.as_deref(), Some("java/lang/Object"));
    assert_eq!(analysis.methods.len(), 1);
    assert_eq!(analysis.methods[0].name, "main");
    assert_eq!(analysis.class_attribute_count, 0);
    assert_eq!(analysis.score, 0);
    assert!(analysis.findings.is_empty());
}

#[test]
fn detects_synthetic_java_abuse_references_and_remote_naming_endpoint() {
    let analysis = JavaAnalyzer::analyze(&suspicious_class()).unwrap();
    for id in [
        "java.runtime_exec",
        "java.process_builder",
        "java.dynamic_class_loader",
        "java.script_engine",
        "java.reflection_class_lookup",
        "java.reflection_invoke",
        "java.reflection_define_class",
        "java.object_deserialization",
        "java.remote_naming_endpoint",
        "java.naming_lookup",
    ] {
        assert!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == id),
            "missing {id}"
        );
    }
    assert_eq!(analysis.score, 100);
}

#[test]
fn jar_inspection_analyzes_compressed_class_members_without_extraction() {
    let class = suspicious_class();
    let jar = zip(&[ZipEntry::deflated("fixture/Probe.class", &class)]);
    let analysis = JavaAnalyzer::analyze_jar(&jar).unwrap();
    assert_eq!(analysis.class_count, 1);
    assert!(analysis.complete);
    assert_eq!(analysis.score, 100);
    assert!(
        analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "java.runtime_exec")
    );
    assert!(
        !analysis
            .findings
            .iter()
            .any(|finding| finding.offset.is_some())
    );
}

#[test]
fn malformed_and_truncated_class_inputs_fail_cleanly() {
    let bytes = suspicious_class();
    for end in 0..bytes.len() {
        assert!(
            JavaAnalyzer::analyze(&bytes[..end]).is_err(),
            "truncated class unexpectedly parsed at {end} bytes"
        );
    }
    let mut broken = benign_class();
    broken[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    broken[10] = 0xff;
    assert!(JavaAnalyzer::analyze(&broken).is_err());

    let baseline = benign_class();
    for index in (0..baseline.len()).step_by(7) {
        let mut mutated = baseline.clone();
        mutated[index] ^= 0x40;
        let _ = JavaAnalyzer::analyze(&mutated);
    }
}

#[test]
fn executable_process_api_evidence_requires_a_validated_invocation_instruction() {
    let owner = decoded(&[
        48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
    ]);
    let mut unused = PoolBuilder::default();
    unused.method_ref(&owner, &decoded(&[63, 34, 63, 57]));
    let unused = JavaAnalyzer::analyze(&unused.class_file()).unwrap();
    assert!(
        unused
            .findings
            .iter()
            .any(|f| f.rule_id == "java.runtime_exec")
    );
    assert!(
        !unused
            .findings
            .iter()
            .any(|f| f.rule_id == "java.bytecode_process_launch")
    );

    let mut called = PoolBuilder::default();
    let reference = called.method_ref(&owner, &decoded(&[63, 34, 63, 57]));
    let bytecode = [0xb8, (reference >> 8) as u8, reference as u8, 0xb1];
    let called = JavaAnalyzer::analyze(&called.class_file_with_code(&bytecode)).unwrap();
    assert!(
        called
            .findings
            .iter()
            .any(|f| f.rule_id == "java.bytecode_process_launch")
    );

    let mut wrong_type = PoolBuilder::default();
    let class_index = wrong_type.class("fixture/Target");
    let bytecode = [0xb8, (class_index >> 8) as u8, class_index as u8, 0xb1];
    assert!(JavaAnalyzer::analyze(&wrong_type.class_file_with_code(&bytecode)).is_err());
}

#[test]
fn bytecode_branches_and_switch_tables_must_target_instruction_boundaries() {
    for valid in [
        crate::masked_bytes!([253, 90, 89, 235]),
        crate::masked_bytes!([
            240, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90
        ]),
    ] {
        assert!(validate_bytecode(valid, &|| false).is_ok());
    }

    for malformed in [
        crate::masked_bytes!([253, 90, 91, 235]), // branches into its own operand
        crate::masked_bytes!([253, 90, 94, 235]), // branches beyond the method body
        crate::masked_bytes!([
            240, 91, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90
        ]), // nonzero tableswitch padding
        crate::masked_bytes!([
            241, 90, 90, 90, 90, 90, 90, 90, 90, 90, 90, 88, 90, 90, 90, 88, 90, 90, 90, 90, 90,
            90, 90, 91, 90, 90, 90, 90
        ]), // lookupswitch keys are out of order
    ] {
        assert_eq!(
            validate_bytecode(malformed, &|| false).unwrap_err().kind,
            AnalysisErrorKind::Malformed
        );
    }
}

#[test]
fn modified_utf8_accepts_null_and_surrogate_pairs_and_rejects_bad_sequences() {
    let decoded =
        decode_modified_utf8(&[b'a', 0xc0, 0x80, 0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80], 0).unwrap();
    assert_eq!(decoded, "a\0😀");
    assert!(decode_modified_utf8(&[0xc2, 0x20], 0).is_err());
}

#[test]
fn deeper_exploit_chains_require_every_owner_qualified_method_reference() {
    {
        let pairs = [
            (
                decoded(&[
                    48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46,
                    9, 46, 40, 63, 59, 55,
                ]),
                decoded(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
            ),
            (
                decoded(&[
                    57, 53, 55, 117, 41, 47, 52, 117, 53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117,
                    34, 59, 54, 59, 52, 117, 51, 52, 46, 63, 40, 52, 59, 54, 117, 34, 41, 54, 46,
                    57, 117, 46, 40, 59, 34, 117, 14, 63, 55, 42, 54, 59, 46, 63, 41, 19, 55, 42,
                    54,
                ]),
                decoded(&[52, 63, 45, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40]),
            ),
        ];
        for missing in 0..=pairs.len() {
            let mut pool = PoolBuilder::default();
            for (index, (owner, method)) in pairs.iter().enumerate() {
                if index != missing {
                    pool.method_ref(owner, method);
                }
            }
            let a = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
            assert_eq!(
                a.findings
                    .iter()
                    .any(|f| f.rule_id == "java.deserialization_transform_chain"),
                missing == pairs.len()
            );
        }
        let mut literal_pool = PoolBuilder::default();
        for (owner, method) in &pairs {
            literal_pool.string(owner);
            literal_pool.string(method);
        }
        let a = JavaAnalyzer::analyze(&literal_pool.class_file()).unwrap();
        assert_eq!(a.score, 0);
        assert!(a.findings.is_empty());
    }
    {
        let pairs = [
            (
                decoded(&[
                    48, 59, 44, 59, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 126, 30,
                    63, 57, 53, 62, 63, 40,
                ]),
                decoded(&[62, 63, 57, 53, 62, 63]),
            ),
            (
                decoded(&[
                    48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62,
                    63, 40,
                ]),
                decoded(&[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]),
            ),
            (
                decoded(&[
                    48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23,
                    63, 46, 50, 53, 62,
                ]),
                decoded(&[51, 52, 44, 53, 49, 63]),
            ),
        ];
        for missing in 0..=pairs.len() {
            let mut pool = PoolBuilder::default();
            for (index, (owner, method)) in pairs.iter().enumerate() {
                if index != missing {
                    pool.method_ref(owner, method);
                }
            }
            let a = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
            assert_eq!(
                a.findings
                    .iter()
                    .any(|f| f.rule_id == "java.encoded_class_loading"),
                missing == pairs.len()
            );
        }
        let mut literal_pool = PoolBuilder::default();
        for (owner, method) in &pairs {
            literal_pool.string(owner);
            literal_pool.string(method);
        }
        let a = JavaAnalyzer::analyze(&literal_pool.class_file()).unwrap();
        assert_eq!(a.score, 0);
        assert!(a.findings.is_empty());
    }
}

#[test]
fn deserialization_execution_chain_needs_execution_and_dynamic_loading_roles() {
    let pairs = [
        (
            decoded(&[
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55,
            ]),
            decoded(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
        ),
        (
            decoded(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63,
            ]),
            decoded(&[63, 34, 63, 57]),
        ),
        (
            decoded(&[
                48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22, 25, 54, 59, 41, 41, 22, 53, 59,
                62, 63, 40,
            ]),
            decoded(&[102, 51, 52, 51, 46, 100]),
        ),
    ];
    for missing in 0..=pairs.len() {
        let mut pool = PoolBuilder::default();
        for (index, (owner, method)) in pairs.iter().enumerate() {
            if index != missing {
                pool.method_ref(owner, method);
            }
        }
        let result = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "java.deserialization_execution_chain"),
            missing == pairs.len()
        );
    }
    let mut literals = PoolBuilder::default();
    for (owner, method) in pairs {
        literals.string(&owner);
        literals.string(&method);
    }
    let result = JavaAnalyzer::analyze(&literals.class_file()).unwrap();
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}

#[test]
fn commons_transformer_gadget_requires_deserialization_method_references() {
    let pairs = [
        (
            decoded(&[
                48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9,
                46, 40, 63, 59, 55,
            ]),
            decoded(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
        ),
        (
            decoded(&[
                53, 40, 61, 117, 59, 42, 59, 57, 50, 63, 117, 57, 53, 55, 55, 53, 52, 41, 117, 57,
                53, 54, 54, 63, 57, 46, 51, 53, 52, 41, 117, 60, 47, 52, 57, 46, 53, 40, 41, 117,
                19, 52, 44, 53, 49, 63, 40, 14, 40, 59, 52, 41, 60, 53, 40, 55, 63, 40,
            ]),
            decoded(&[46, 40, 59, 52, 41, 60, 53, 40, 55]),
        ),
    ];
    for missing in 0..=pairs.len() {
        let mut pool = PoolBuilder::default();
        for (index, (owner, method)) in pairs.iter().enumerate() {
            if index != missing {
                pool.method_ref(owner, method);
            }
        }
        let analysis = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
        assert_eq!(
            analysis
                .findings
                .iter()
                .any(|finding| finding.rule_id == "java.commons_deserialization_gadget"),
            missing == pairs.len()
        );
    }
    let mut literal_only = PoolBuilder::default();
    for (owner, method) in pairs {
        literal_only.string(&owner);
        literal_only.string(&method);
    }
    let analysis = JavaAnalyzer::analyze(&literal_only.class_file()).unwrap();
    assert!(analysis.findings.is_empty());
    assert_eq!(analysis.score, 0);
}

#[test]
fn remote_class_loading_requires_network_source_definition_and_reflection() {
    let pairs = [
        (
            decoded(&[48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22]),
            decoded(&[53, 42, 63, 52, 9, 46, 40, 63, 59, 55]),
        ),
        (
            decoded(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63,
                40,
            ]),
            decoded(&[62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]),
        ),
        (
            decoded(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 40, 63, 60, 54, 63, 57, 46, 117, 23, 63,
                46, 50, 53, 62,
            ]),
            decoded(&[51, 52, 44, 53, 49, 63]),
        ),
    ];
    for missing in 0..=pairs.len() {
        let mut pool = PoolBuilder::default();
        for (index, (owner, method)) in pairs.iter().enumerate() {
            if index != missing {
                pool.method_ref(owner, method);
            }
        }
        let result = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule_id == "java.remote_class_loading_chain"),
            missing == pairs.len()
        );
    }

    let mut literals = PoolBuilder::default();
    for (owner, method) in pairs {
        literals.string(&owner);
        literals.string(&method);
    }
    let result = JavaAnalyzer::analyze(&literals.class_file()).unwrap();
    assert!(
        !result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "java.remote_class_loading_chain")
    );
}

#[test]
fn ordinary_base64_decode_and_method_name_lookalikes_are_clean() {
    let mut pool = PoolBuilder::default();
    pool.method_ref(
        &decoded(&[
            48, 59, 44, 59, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110, 126, 30, 63, 57,
            53, 62, 63, 40,
        ]),
        "decode",
    );
    pool.method_ref(
        "fixture/Document",
        crate::masked!([40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
    );
    pool.method_ref(
        "fixture/Plugin",
        crate::masked!([62, 63, 60, 51, 52, 63, 25, 54, 59, 41, 41]),
    );
    let a = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.findings.is_empty());
}

#[test]
fn remote_naming_chain_requires_lookup_endpoint_and_execution_capability() {
    let owner = decoded(&[
        48, 59, 44, 59, 34, 117, 52, 59, 55, 51, 52, 61, 117, 19, 52, 51, 46, 51, 59, 54, 25, 53,
        52, 46, 63, 34, 46,
    ]);
    let lookup = decoded(&[54, 53, 53, 49, 47, 42]);
    let source = decoded(&[
        48, 59, 44, 59, 117, 51, 53, 117, 21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9, 46, 40,
        63, 59, 55,
    ]);
    let read = decoded(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]);
    let endpoint = decoded(&[
        54, 62, 59, 42, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 46, 63, 41, 46, 117, 53, 56,
        48, 63, 57, 46,
    ]);
    for missing in 0..=3 {
        let mut pool = PoolBuilder::default();
        if missing != 0 {
            pool.method_ref(&owner, &lookup);
        }
        if missing != 1 {
            pool.method_ref(&source, &read);
        }
        if missing != 2 {
            pool.string(&endpoint);
        }
        let a = JavaAnalyzer::analyze(&pool.class_file()).unwrap();
        assert_eq!(
            a.findings
                .iter()
                .any(|f| f.rule_id == "java.remote_naming_execution_chain"),
            missing == 3
        );
    }
}

#[test]
fn native_library_delivery_requires_every_qualified_reference_and_ignores_literals() {
    use crate::parsers::test_support::deep::{java, native_library_methods};
    let methods = native_library_methods();
    for missing in 0..=methods.len() {
        let refs: Vec<_> = methods
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, (owner, name))| (owner.as_str(), name.as_str()))
            .collect();
        let result = JavaAnalyzer::analyze(&java(&refs, &[])).unwrap();
        assert_eq!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "java.remote_native_library"),
            missing == methods.len()
        );
        if missing < methods.len() {
            assert_eq!(result.score, 0);
            assert!(result.findings.is_empty());
        }
    }
    for changed in 0..methods.len() {
        let mut methods = methods.clone();
        methods[changed].0 = "fixture/Lookalike".to_owned();
        let refs: Vec<_> = methods
            .iter()
            .map(|(o, n)| (o.as_str(), n.as_str()))
            .collect();
        assert_eq!(JavaAnalyzer::analyze(&java(&refs, &[])).unwrap().score, 0);
    }
    let literals: Vec<_> = methods
        .iter()
        .flat_map(|(o, n)| [o.as_str(), n.as_str()])
        .collect();
    assert_eq!(
        JavaAnalyzer::analyze(&java(&[], &literals)).unwrap().score,
        0
    );
}
