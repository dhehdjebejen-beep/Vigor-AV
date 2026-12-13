use super::*;

fn decode(encoded: &[u8]) -> Vec<u8> {
    encoded.iter().map(|b| b ^ 0x5a).collect()
}

#[test]
fn opcode_lengths_keep_immediates_and_vector_operands_out_of_the_instruction_stream() {
    let cases: &[(&[u8], u8, InstructionKind)] = &[
        (&[110, 85], 2, InstructionKind::Xor),
        (&[60, 111, 110, 72], 4, InstructionKind::Xor),
        (&[60, 18, 111, 91, 88, 89, 94], 7, InstructionKind::Xor),
        (&[234, 85], 2, InstructionKind::Other),
        (
            &[250, 91, 88, 89, 94, 95, 92, 93, 82],
            9,
            InstructionKind::Other,
        ),
        (&[85, 69, 30, 90, 90], 5, InstructionKind::Nop),
        (&[85, 42, 154, 95], 4, InstructionKind::Other),
        (&[85, 98, 171, 30, 126, 82], 6, InstructionKind::Other),
        (&[60, 85, 96, 85, 154, 95], 6, InstructionKind::Other),
        (&[159, 162, 45], 3, InstructionKind::Other),
        (&[159, 162, 2, 154], 4, InstructionKind::Other),
        (&[158, 185, 35, 85, 154, 95], 6, InstructionKind::Other),
        (&[165, 78, 223, 91, 88, 89, 94], 7, InstructionKind::Call),
        (&[165, 62, 126, 82], 4, InstructionKind::Jump),
        (&[146, 94, 90, 90], 4, InstructionKind::Other),
        (&[144, 94, 90], 3, InstructionKind::Return),
        (&[131, 30, 126, 82], 4, InstructionKind::Other),
        (&[60, 178, 90, 90, 90, 90], 6, InstructionKind::Call),
        (
            &[60, 85, 223, 90, 90, 90, 90],
            7,
            InstructionKind::ConditionalJump,
        ),
    ];
    for &(encoded, length, kind) in cases {
        let code = decode(encoded);
        let analysis = analyze(&code, Architecture::X64, 0, 0x1000);
        assert_eq!(analysis.instructions.len(), 1, "{encoded:?}");
        assert_eq!(analysis.instructions[0].length, length, "{encoded:?}");
        assert_eq!(analysis.instructions[0].kind, kind, "{encoded:?}");
        assert!(analysis.syscall_offsets.is_empty(), "{encoded:?}");
        for prefix in 0..code.len() {
            let partial = analyze(&code[..prefix], Architecture::X64, 0, 0);
            assert!(
                partial
                    .instructions
                    .iter()
                    .all(|i| i.offset + u64::from(i.length) <= prefix as u64)
            );
        }
    }
}

#[test]
fn evex_xop_map_and_3dnow_immediate_lengths_are_kept_in_sync() {
    let cases: &[(&[u8], Architecture, u8)] = &[
        (&[0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc0], Architecture::X64, 6),
        (
            &[0x62, 0xf3, 0x7d, 0x48, 0x0f, 0xc0, 0x01],
            Architecture::X64,
            7,
        ),
        // VPCMOV includes a fourth-source selector byte.
        (
            crate::masked_bytes!([213, 178, 34, 248, 154, 90]),
            Architecture::X64,
            6,
        ),
        (&[0x8f, 0xea, 0x78, 0xcc, 0xc0, 0x01], Architecture::X64, 6),
        (&[0xc5, 0xf8, 0x77], Architecture::X64, 3),
        (&[0xc4, 0xe2, 0x7d, 0x00, 0xc0], Architecture::X64, 5),
        (&[0x0f, 0x0f, 0xc0, 0xbf], Architecture::X86, 4),
        (&[0x66, 0x9a, 0x34, 0x12, 0x78, 0x56], Architecture::X86, 6),
        (&[0xea, 0x34, 0x12, 0, 0, 0x78, 0x56], Architecture::X86, 7),
        (&[0xd4, 0x0a], Architecture::X86, 2),
        (&[0xe7, 0x80], Architecture::X86, 2),
        // In 32-bit mode 0x62 remains BOUND unless the full EVEX signature is present.
        (&[0x62, 0x40, 0x04], Architecture::X86, 3),
    ];
    for &(code, architecture, length) in cases {
        let analysis = analyze(code, architecture, 0, 0x1000);
        assert_eq!(analysis.instructions[0].length, length, "{code:02x?}");
        assert!(analysis.instructions.iter().all(|i| i.length <= 15));
    }
}

#[test]
fn transactional_fallback_and_legacy_interrupt_returns_have_explicit_flow() {
    let xbegin = analyze(
        &[0xc7, 0xf8, 0, 0, 0, 0, 0xcf],
        Architecture::X64,
        0x20,
        0x5000,
    );
    assert_eq!(xbegin.instructions[0].length, 6);
    assert_eq!(xbegin.instructions[0].flow, Some(FlowKind::ConditionalJump));
    assert_eq!(xbegin.instructions[0].branch_target, Some(0x5006));
    assert_eq!(xbegin.instructions[1].flow, Some(FlowKind::Return));

    let interrupts = analyze(&[0xf1, 0xcf], Architecture::X86, 0, 0x6000);
    assert_eq!(
        interrupts.instructions[0].kind,
        InstructionKind::Interrupt(1)
    );
    assert_eq!(interrupts.instructions[1].flow, Some(FlowKind::Return));
}

#[test]
fn fixed_flag_predicates_simplify_cfg_edges_and_need_repetition_or_corroboration() {
    let repeated = [
        0x39, 0xc0, // cmp eax, eax: equal is always true
        0x75, 0x01, // jne is always false
        0x90, 0x39, 0xc0, 0x74, 0x01, // je is always true
        0x90, 0xc3,
    ];
    let result = analyze(&repeated, Architecture::X64, 40, 0x1000);
    assert_eq!(result.opaque_predicates.len(), 2);
    assert_eq!(
        result
            .opaque_predicates
            .iter()
            .map(|predicate| predicate.taken)
            .collect::<Vec<_>>(),
        [false, true]
    );
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.rule_id == "disasm.opaque_predicate")
    );
    assert!(result.cfg_edges.iter().any(|edge| {
        edge.source == 0x1002 && edge.kind == FlowKind::ConditionalJump && edge.target == 0x1005
    }));
    assert!(
        !result
            .deobfuscated_cfg_edges
            .iter()
            .any(|edge| { edge.source == 0x1002 && edge.kind == FlowKind::ConditionalJump })
    );
    assert!(
        !result
            .deobfuscated_cfg_edges
            .iter()
            .any(|edge| { edge.source == 0x1007 && edge.kind == FlowKind::Fallthrough })
    );

    let single = [0x39, 0xc0, 0x74, 0x00, 0xc3];
    let benign = analyze(&single, Architecture::X64, 0, 0x2000);
    assert_eq!(benign.opaque_predicates.len(), 1);
    assert!(
        !benign
            .findings
            .iter()
            .any(|f| f.rule_id == "disasm.opaque_predicate")
    );
    assert_eq!(benign.score, 0);
}

#[test]
fn zero_result_comparisons_and_idioms_make_conditional_edges_deterministic() {
    for code in [
        &[0x39, 0xc0, 0x75, 0x01, 0x90, 0xc3][..], // cmp eax, eax; jne
        &[0x29, 0xc0, 0x75, 0x01, 0x90, 0xc3][..], // sub eax, eax; jne
        &[0x31, 0xc0, 0x75, 0x01, 0x90, 0xc3][..], // xor eax, eax; jne
        &[0x45, 0x31, 0xc0, 0x75, 0x01, 0x90, 0xc3][..], // xor r8d, r8d; jne
    ] {
        let result = analyze(code, Architecture::X64, 0, 0x2000);
        assert_eq!(result.opaque_predicates.len(), 1, "{code:02x?}");
        assert!(!result.opaque_predicates[0].taken, "{code:02x?}");
        assert!(result.cfg_edges.iter().any(|edge| {
            edge.source == result.opaque_predicates[0].branch_address
                && edge.kind == FlowKind::ConditionalJump
        }));
        assert!(!result.deobfuscated_cfg_edges.iter().any(|edge| {
            edge.source == result.opaque_predicates[0].branch_address
                && edge.kind == FlowKind::ConditionalJump
        }));
        assert_eq!(result.score, 0, "a single predictable branch is not scored");
    }

    // REX.R and REX.B must identify the same extended register. Here the
    // operands differ, so the branch remains unresolved.
    let different_extended_registers = [0x45, 0x31, 0xc8, 0x75, 0x01, 0x90, 0xc3];
    let result = analyze(&different_extended_registers, Architecture::X64, 0, 0x2000);
    assert!(result.opaque_predicates.is_empty());
    assert_eq!(result.score, 0);
}

#[test]
fn constant_move_and_equal_immediate_comparison_simplify_predicate_edges() {
    let equal = [
        0xb8, 1, 0, 0, 0, // mov eax, 1
        0x83, 0xf8, 1, // cmp eax, 1
        0x75, 1, // jne is always false
        0x90, 0xc3,
    ];
    let result = analyze(&equal, Architecture::X64, 60, 0x5000);
    assert_eq!(result.opaque_predicates.len(), 1);
    assert!(!result.opaque_predicates[0].taken);
    assert_eq!(result.score, 0);
    assert!(
        !result
            .deobfuscated_cfg_edges
            .iter()
            .any(|edge| { edge.source == 0x5008 && edge.kind == FlowKind::ConditionalJump })
    );

    let unequal = [0xb8, 1, 0, 0, 0, 0x83, 0xf8, 2, 0x74, 1, 0x90, 0xc3];
    let result = analyze(&unequal, Architecture::X64, 0, 0x6000);
    assert_eq!(result.opaque_predicates.len(), 1);
    assert!(!result.opaque_predicates[0].taken);
    assert_eq!(result.score, 0);

    // A 16-bit write cannot establish the unknown high bits of a 32-bit
    // register comparison.
    let width_mismatch = [0x66, 0xb8, 1, 0, 0x83, 0xf8, 1, 0x74, 1, 0x90, 0xc3];
    let result = analyze(&width_mismatch, Architecture::X64, 0, 0x7000);
    assert!(result.opaque_predicates.is_empty());
}

#[test]
fn deobfuscated_cfg_threads_direct_jump_stubs_and_preserves_cycles() {
    let chain = [0xeb, 0x02, 0x90, 0x90, 0xeb, 0x02, 0x90, 0x90, 0xc3];
    let result = analyze(&chain, Architecture::X64, 0, 0x3000);
    assert!(result.cfg_edges.iter().any(|edge| {
        edge.source == 0x3000 && edge.kind == FlowKind::Jump && edge.target == 0x3004
    }));
    assert!(result.deobfuscated_cfg_edges.iter().any(|edge| {
        edge.source == 0x3000 && edge.kind == FlowKind::Jump && edge.target == 0x3008
    }));

    let cycle = [0xeb, 0x00, 0xeb, 0xfc];
    let result = analyze(&cycle, Architecture::X64, 0, 0x4000);
    assert!(result.deobfuscated_cfg_edges.iter().any(|edge| {
        edge.source == 0x4000 && edge.kind == FlowKind::Jump && edge.target == 0x4002
    }));
}

#[test]
fn returns_indirect_transfers_and_normal_block_fallthrough_have_correct_cfg_boundaries() {
    let code = decode(&[47, 88, 202, 202, 153, 165, 138, 165, 186, 153]);
    let a = analyze(&code, Architecture::X64, 0, 0x1000);
    assert_eq!(
        a.basic_blocks
            .iter()
            .map(|b| (b.start, b.end))
            .collect::<Vec<_>>(),
        [(0, 2), (2, 4), (4, 5), (5, 7), (7, 9), (9, 10)]
    );
    assert!(a.cfg_edges.contains(&CfgEdge {
        source: 0x1003,
        target: 0x1004,
        kind: FlowKind::Fallthrough
    }));
    assert!(a.cfg_edges.contains(&CfgEdge {
        source: 0x1005,
        target: 0x1007,
        kind: FlowKind::Fallthrough
    }));
    assert!(
        !a.cfg_edges
            .iter()
            .any(|e| matches!(e.source, 0x1004 | 0x1007))
    );
    assert_eq!(a.cyclomatic_complexity, 4); // one diamond plus two disconnected entries
}

#[test]
fn jump_threading_requires_corroboration_and_cycles_are_bounded() {
    let mut code = decode(&[177, 90, 177, 90, 177, 90, 177, 90, 153]);
    let benign = analyze(&code, Architecture::X64, 200, 0x1000);
    assert_eq!(benign.jump_chain_offsets, [200]);
    assert_eq!(benign.score, 0);
    code.extend(decode(&[63, 18, 209, 94, 127, 58, 90, 90, 90]));
    let suspicious = analyze(&code, Architecture::X64, 200, 0x1000);
    assert!(
        suspicious
            .findings
            .iter()
            .any(|f| f.rule_id == "disasm.obfuscated_flow")
    );
    let cycle = decode(&[177, 90, 177, 166]);
    assert!(
        analyze(&cycle, Architecture::X64, 0, u64::MAX - 8)
            .jump_chain_offsets
            .is_empty()
    );
}

#[test]
fn decoder_and_cfg_survive_deterministic_mutations_in_both_modes() {
    let mut state = 0x1234_5678u32;
    for length in 0..512 {
        let code: Vec<_> = (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        for mode in [Architecture::X86, Architecture::X64] {
            let a = analyze(&code, mode, u64::MAX - 8, u64::MAX - 8);
            assert!(a.analyzed_bytes <= code.len());
            assert!(
                a.instructions
                    .iter()
                    .all(|i| i.length > 0 && i.length <= 15)
            );
            assert!(
                a.basic_blocks
                    .iter()
                    .all(|b| b.start < b.end && b.end <= code.len() as u64)
            );
        }
    }
}

#[test]
fn sse4a_legacy_and_operand_sized_transaction_encodings_stay_aligned() {
    let cases: &[(&[u8], Architecture, u8)] = &[
        (&[60, 85, 34, 154, 85, 223], Architecture::X64, 6),
        (&[168, 85, 34, 154, 85, 223], Architecture::X64, 6),
        (&[60, 85, 35, 154], Architecture::X64, 4),
        (&[60, 157, 162, 90, 90], Architecture::X64, 5),
        (&[60, 157, 162, 90, 90], Architecture::X86, 5),
        (&[108, 58], Architecture::X86, 2),
        (&[60, 54], Architecture::X86, 2),
        (&[108, 60, 157, 162, 90, 90], Architecture::X64, 6),
    ];
    for &(encoded, architecture, length) in cases {
        let code = decode(encoded);
        let result = analyze(&code, architecture, 0, 0x1000);
        assert_eq!(result.instructions[0].length, length, "{code:02x?}");
        assert!(result.syscall_offsets.is_empty());
        for end in 0..code.len() {
            let partial = analyze(&code[..end], architecture, 0, 0);
            assert!(
                partial
                    .instructions
                    .iter()
                    .all(|i| i.offset + u64::from(i.length) <= end as u64)
            );
        }
    }
    let code = decode(&[60, 157, 162, 166, 165]);
    let result = analyze(&code, Architecture::X64, 0, 0x1000);
    assert_eq!(result.instructions[0].branch_target, Some(0x1001));
}

#[test]
fn legacy_prefix_after_rex_cancels_rex_width_and_register_extension() {
    let code = decode(&[19, 60, 226, 91, 90, 60, 217, 162, 91, 47, 91, 202, 153]);
    let result = analyze(&code, Architecture::X64, 0, 0x1000);
    assert_eq!(result.instructions[0].writes_register, Some((0, 1, 2)));
    assert_eq!(result.instructions[0].length, 5);
    assert_eq!(result.opaque_predicates.len(), 1);
    assert!(!result.opaque_predicates[0].taken);
    assert_eq!(result.score, 0);
}

#[test]
fn immediate_comparisons_resolve_unsigned_signed_overflow_and_parity_conditions() {
    let cases = [
        (
            0u32,
            1u8,
            [
                false, true, true, false, false, true, true, false, true, false, true, false, true,
                false, true, false,
            ],
        ),
        (
            0x8000_0000,
            1,
            [
                true, false, false, true, false, true, false, true, false, true, true, false, true,
                false, true, false,
            ],
        ),
        (
            3,
            1,
            [
                false, true, false, true, false, true, false, true, false, true, false, true,
                false, true, false, true,
            ],
        ),
    ];
    for (value, rhs, conditions) in cases {
        for (condition, taken) in conditions.into_iter().enumerate() {
            let mut code = decode(&[226]);
            code.extend_from_slice(&value.to_le_bytes());
            code.extend_from_slice(&decode(&[217, 162]));
            code.push(rhs);
            code.push(0x70 | condition as u8);
            code.extend_from_slice(&decode(&[91, 202, 153]));
            let result = analyze(&code, Architecture::X64, 0, 0x1000);
            assert_eq!(result.opaque_predicates.len(), 1);
            assert_eq!(
                result.opaque_predicates[0].taken, taken,
                "value {value:x} condition {condition:x}"
            );
            assert_eq!(
                result
                    .deobfuscated_cfg_edges
                    .iter()
                    .filter(|e| e.source == 0x1008)
                    .count(),
                1
            );
            assert_eq!(result.score, 0);
        }
    }
}

#[test]
fn c7_constant_moves_and_signed_immediates_preserve_operand_width() {
    for (encoded, architecture) in [
        (
            &[
                157, 154, 165, 165, 165, 165, 217, 162, 165, 46, 91, 202, 153,
            ][..],
            Architecture::X86,
        ),
        (
            &[
                18, 157, 154, 165, 165, 165, 165, 18, 217, 162, 165, 46, 91, 202, 153,
            ][..],
            Architecture::X64,
        ),
        (
            &[
                18, 157, 154, 165, 165, 165, 165, 18, 103, 165, 165, 165, 165, 46, 91, 202, 153,
            ][..],
            Architecture::X64,
        ),
        (
            &[60, 157, 154, 165, 165, 60, 217, 162, 165, 46, 91, 202, 153][..],
            Architecture::X86,
        ),
    ] {
        let result = analyze(&decode(encoded), architecture, 0, 0);
        assert_eq!(result.opaque_predicates.len(), 1, "{encoded:?}");
        assert!(result.opaque_predicates[0].taken);
        assert_eq!(result.score, 0);
    }
}

#[test]
fn constant_test_register_and_masks_prove_flags_without_guessing_unknown_values() {
    for encoded in [
        &[226, 90, 90, 90, 218, 223, 154, 34, 91, 202, 153][..],
        &[226, 88, 90, 90, 90, 243, 91, 90, 90, 90, 46, 91, 202, 153][..],
        &[
            226, 88, 90, 90, 90, 173, 154, 91, 90, 90, 90, 46, 91, 202, 153,
        ][..],
    ] {
        let result = analyze(&decode(encoded), Architecture::X64, 0, 0);
        assert_eq!(result.opaque_predicates.len(), 1, "{encoded:?}");
        assert!(result.opaque_predicates[0].taken);
        assert_eq!(result.score, 0);
    }
    let result = analyze(
        &decode(&[223, 154, 46, 91, 202, 153]),
        Architecture::X64,
        0,
        0,
    );
    assert!(result.opaque_predicates.is_empty());
}

#[test]
fn alternate_entries_to_comparison_or_branch_invalidate_local_predicate_proofs() {
    for encoded in [
        &[177, 95, 226, 91, 90, 90, 90, 217, 162, 91, 47, 91, 202, 153][..],
        &[177, 82, 226, 91, 90, 90, 90, 217, 162, 91, 47, 91, 202, 153][..],
        &[177, 88, 99, 154, 47, 91, 202, 153][..],
    ] {
        let result = analyze(&decode(encoded), Architecture::X64, 0, 0x1000);
        assert!(result.opaque_predicates.is_empty(), "{encoded:?}");
        assert_eq!(result.cfg_edges, result.deobfuscated_cfg_edges);
        assert_eq!(result.score, 0);
    }
}

#[test]
fn predicate_locations_share_one_limit_across_proof_kinds() {
    let mut code = Vec::new();
    for _ in 0..160 {
        code.extend_from_slice(&decode(&[99, 154, 47, 90]));
        code.extend_from_slice(&decode(&[226, 91, 90, 90, 90, 217, 162, 91, 47, 90]));
    }
    let result = analyze(&code, Architecture::X64, 0, 0);
    assert_eq!(result.opaque_predicates.len(), MAX_FEATURE_LOCATIONS);
}

#[test]
fn byte_moves_track_legacy_high_bytes_and_effective_rex_registers() {
    for (encoded, register, mode) in [
        (
            &[238, 121, 218, 166, 121, 46, 91, 202, 153][..],
            16,
            Architecture::X86,
        ),
        (
            &[238, 121, 218, 166, 121, 46, 91, 202, 153][..],
            16,
            Architecture::X64,
        ),
        (
            &[26, 238, 121, 26, 218, 166, 121, 46, 91, 202, 153][..],
            4,
            Architecture::X64,
        ),
        (
            &[27, 238, 121, 27, 218, 166, 121, 46, 91, 202, 153][..],
            12,
            Architecture::X64,
        ),
        (
            &[156, 158, 121, 218, 166, 121, 46, 91, 202, 153][..],
            16,
            Architecture::X64,
        ),
        (
            &[27, 60, 238, 121, 218, 166, 121, 46, 91, 202, 153][..],
            16,
            Architecture::X64,
        ),
    ] {
        let result = analyze(&decode(encoded), mode, 0, 0);
        assert_eq!(
            result.instructions[0].writes_register,
            Some((register, 0x23, 1))
        );
        assert_eq!(result.opaque_predicates.len(), 1);
        assert!(result.opaque_predicates[0].taken);
        assert_eq!(result.score, 0);
    }
    // AH and SPL are different byte registers despite sharing the low opcode bits.
    let result = analyze(
        &decode(&[238, 121, 26, 218, 166, 121, 46, 91, 202, 153]),
        Architecture::X64,
        0,
        0,
    );
    assert!(result.opaque_predicates.is_empty());
    // A memory destination cannot define a register constant.
    let result = analyze(
        &decode(&[156, 90, 121, 218, 162, 121, 46, 91, 202, 153]),
        Architecture::X64,
        0,
        0,
    );
    assert!(result.opaque_predicates.is_empty());
}

#[test]
fn byte_immediate_flags_cover_all_low_and_high_byte_values() {
    for value in 0u8..=255 {
        for (condition, expected) in [
            (2, value < 128),
            (4, value == 128),
            (8, value.wrapping_sub(128) & 128 != 0),
        ] {
            let mut bytes = decode(&[238]);
            bytes.push(value);
            bytes.extend_from_slice(&decode(&[218, 166, 218]));
            bytes.extend_from_slice(&[0x70 | condition, 1, 0x90, 0xc3]);
            let a = analyze(&bytes, Architecture::X64, 0, 0);
            assert_eq!(a.opaque_predicates.len(), 1);
            assert_eq!(
                a.opaque_predicates[0].taken, expected,
                "value {value}, condition {condition}"
            );
        }
    }
}

#[test]
fn flag_proofs_cross_only_short_padding_and_reject_alternate_entries() {
    let bytes = decode(&[234, 121, 202, 102, 121, 60, 202, 46, 91, 202, 153]);
    for mode in [Architecture::X86, Architecture::X64] {
        let a = analyze(&bytes, mode, 0, 0x1000);
        assert_eq!(a.opaque_predicates.len(), 1);
        assert!(a.opaque_predicates[0].taken);
        assert_eq!(
            a.deobfuscated_cfg_edges
                .iter()
                .filter(|e| e.source == 0x1007)
                .count(),
            1
        );
        assert_eq!(a.score, 0);
    }
    // Direct entry into either padding run skips part of the proof.
    for target in [2usize, 3, 5, 7] {
        let mut entered = decode(&[177, 90]);
        entered[1] = target as u8;
        entered.extend_from_slice(&bytes);
        assert!(
            analyze(&entered, Architecture::X64, 0, 0)
                .opaque_predicates
                .is_empty(),
            "{target}"
        );
    }
    for padding in [8, 9] {
        let mut bytes = decode(&[234, 91, 102, 91]);
        bytes.extend(std::iter::repeat_n(0x90, padding));
        bytes.extend_from_slice(&decode(&[46, 91, 202, 153]));
        assert_eq!(
            analyze(&bytes, Architecture::X64, 0, 0)
                .opaque_predicates
                .len(),
            usize::from(padding == 8)
        );
    }
}

#[test]
fn extended_accumulator_exchange_and_reserved_nops_do_not_preserve_proofs() {
    for middle in [
        decode(&[27, 202]),
        decode(&[85, 69, 146]),
        decode(&[26, 202, 217, 154, 91]),
    ] {
        let mut bytes = decode(&[99, 154]);
        bytes.extend_from_slice(&middle);
        bytes.extend_from_slice(&decode(&[46, 91, 202, 153]));
        let a = analyze(&bytes, Architecture::X64, 0, 0);
        assert!(a.opaque_predicates.is_empty());
    }
    let prefixed = decode(&[60, 85, 84, 61, 141, 60, 148]);
    let a = analyze(&prefixed, Architecture::X86, 0, 0);
    assert_eq!(
        a.instructions.iter().map(|i| i.length).collect::<Vec<_>>(),
        [3, 2, 2]
    );
    assert_eq!(a.instructions[2].kind, InstructionKind::Interrupt(4));
    assert_eq!(a.score, 0);
    for end in 0..prefixed.len() {
        for mode in [Architecture::X86, Architecture::X64] {
            let a = analyze(&prefixed[..end], mode, 0, 0);
            assert!(
                a.instructions
                    .iter()
                    .all(|i| i.offset + u64::from(i.length) <= end as u64)
            );
        }
    }
}

#[test]
fn cfg_threads_padded_thunks_but_keeps_cycles_and_nonpadding_instructions() {
    let bytes = decode(&[177, 88, 153, 153, 60, 202, 177, 88, 153, 153, 153]);
    let a = analyze(&bytes, Architecture::X64, 0, 0x1000);
    assert_eq!(a.cfg_edges[0].target, 0x1004);
    assert_eq!(a.deobfuscated_cfg_edges[0].target, 0x100a);
    assert_eq!(a.score, 0);
    for bytes in [
        decode(&[177, 90, 202, 177, 161]),
        decode(&[177, 90, 27, 202, 177, 91, 153, 153]),
    ] {
        let a = analyze(&bytes, Architecture::X64, 0, 0);
        assert_eq!(a.cfg_edges, a.deobfuscated_cfg_edges);
    }
}
