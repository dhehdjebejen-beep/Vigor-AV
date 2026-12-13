//! Inert bytecode operands must never be read before instruction bounds checks.
use super::*;

fn pool() -> Vec<Option<CpEntry>> {
    vec![
        None,
        Some(CpEntry::Class(2)),
        Some(CpEntry::Utf8("fixture/Type".into())),
    ]
}

#[test]
fn iteration57_cast_operands_are_bounded_and_require_a_class_constant() {
    for &opcode in crate::masked_bytes!([154, 155]) {
        for index in 0..=u16::MAX {
            let mut code = vec![opcode];
            code.extend_from_slice(&index.to_be_bytes());
            for end in 1..=code.len() {
                let result = validate_bytecode_with_pool(
                    &code[..end],
                    &pool(),
                    &|| false,
                    &mut std::collections::BTreeSet::new(),
                );
                assert_eq!(
                    result.is_ok(),
                    end == 3 && index == 1,
                    "{opcode:x} {index} {end}"
                );
                if let Err(error) = result {
                    assert_eq!(error.kind, AnalysisErrorKind::Malformed);
                }
            }
        }
    }
}

#[test]
fn iteration57_cast_operands_cannot_become_instructions_or_branch_destinations() {
    for &opcode in crate::masked_bytes!([154, 155]) {
        // This constant index's low byte is itself an opcode. It is data.
        let mut pool = vec![None; 256];
        pool[1] = Some(CpEntry::Utf8("fixture/Type".into()));
        pool[0xb1] = Some(CpEntry::Class(1));
        let mut code = vec![opcode, 0, 0xb1];
        code.extend_from_slice(crate::masked_bytes!([235]));
        assert!(
            validate_bytecode_with_pool(
                &code,
                &pool,
                &|| false,
                &mut std::collections::BTreeSet::new(),
            )
            .is_ok()
        );
        // GOTO at offset zero enters the constant-pool operand at offset four.
        let mut code = crate::masked_bytes!([253, 90, 94]).to_vec();
        code.extend_from_slice(&[opcode, 0, 0xb1]);
        let error = validate_bytecode_with_pool(
            &code,
            &pool,
            &|| false,
            &mut std::collections::BTreeSet::new(),
        )
        .unwrap_err();
        assert!(error.message.contains("operand"));
    }
}

#[test]
fn iteration57_all_jvm_opcodes_and_short_tails_are_panic_free_with_a_pool() {
    for opcode in 0..=u8::MAX {
        let mut code = vec![opcode];
        code.extend((0..12).map(|i| opcode.wrapping_add(i)));
        for end in 0..=code.len() {
            let _ = validate_bytecode_with_pool(
                &code[..end],
                &pool(),
                &|| false,
                &mut std::collections::BTreeSet::new(),
            );
        }
    }
}

#[test]
fn iteration59_repeated_bytecode_invocations_deduplicate_within_the_class_budget() {
    let pool = vec![
        None,
        Some(CpEntry::MethodRef(2, 4)),
        Some(CpEntry::Class(3)),
        Some(CpEntry::Utf8("fixture/Type".into())),
        Some(CpEntry::NameAndType(5, 6)),
        Some(CpEntry::Utf8("inspect".into())),
        Some(CpEntry::Utf8("()V".into())),
    ];
    let bytecode = crate::masked_bytes!([226, 90, 91]).repeat(21_845);
    let mut invoked = std::collections::BTreeSet::new();

    validate_bytecode_with_pool(&bytecode, &pool, &|| false, &mut invoked).unwrap();

    assert_eq!(invoked, [1u16].into_iter().collect());
}
