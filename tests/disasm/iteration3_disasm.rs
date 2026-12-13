//! Decoder and local CFG proofs over inert encodings, never executable fixtures.
use vigor_scanner::disasm::{self, Architecture, FlowKind, InstructionKind};

#[test]
fn xop_imm32_operands_cannot_invent_instructions_or_cfg_edges() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in [0x10, 0x12] {
            for value in 0..=255u8 {
                let mut code = vigor_scanner::masked::decode(&[213, 176, 34]);
                code.extend([opcode, 0xc0]);
                code.extend([value; 4]);
                code.push(0xc3);
                let result = disasm::analyze(&code, architecture, 0, 0x1000);
                assert_eq!(result.instructions.len(), 2, "{opcode:x}/{value:x}");
                assert_eq!(result.instructions[0].length, 9);
                assert_eq!(result.instructions[1].kind, InstructionKind::Return);
                assert!(result.cfg_edges.is_empty());
                assert_eq!(result.score, 0);
            }
            // A SIB operand with a displacement precedes the immediate.
            let mut code = vigor_scanner::masked::decode(&[213, 176, 34]);
            code.extend([opcode, 0x84, 0x24]);
            code.extend([0; 4]);
            code.extend(vigor_scanner::masked::decode(&[85, 95, 177, 164]));
            code.push(0xc3);
            let result = disasm::analyze(&code, architecture, 0, 0);
            assert_eq!(result.instructions[0].length, 14);
            assert_eq!(result.instructions.len(), 2);
            assert!(result.syscall_offsets.is_empty());
            assert_eq!(result.score, 0);
        }
    }
}

#[test]
fn prefixed_legacy_register_string_and_flag_opcodes_preserve_instruction_boundaries() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in (0x50..=0x5f)
            .chain(0x6c..=0x6f)
            .chain(0x91..=0x99)
            .chain(0x9b..=0x9f)
            .chain(0xa4..=0xa7)
            .chain(0xaa..=0xaf)
            .chain([
                0xc9, 0xd7, 0xec, 0xed, 0xee, 0xef, 0xf4, 0xf5, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            ])
        {
            let code = [0x66, 0x67, opcode, 0xc3];
            let result = disasm::analyze(&code, architecture, 0, 0);
            assert_eq!(result.instructions.len(), 2, "{opcode:x}");
            assert_eq!(result.instructions[0].length, 3);
            assert_eq!(result.instructions[1].kind, InstructionKind::Return);
            assert_eq!(result.score, 0);
        }
    }
    for opcode in (0x40..=0x4f).chain([0x60, 0x61]) {
        let result = disasm::analyze(&[0x66, opcode, 0xc3], Architecture::X86, 0, 0);
        assert_eq!(result.instructions[0].length, 2);
        assert_eq!(result.instructions[1].kind, InstructionKind::Return);
    }
}

fn zero_code(opcode: u8, prefix: &[u8], branch: u8) -> Vec<u8> {
    let mut code = prefix.to_vec();
    code.extend([opcode, 0xc9, branch, 1, 0xc3, 0xc3]);
    code
}

#[test]
fn zero_idioms_prove_counter_branches_and_subsequent_comparisons_with_correct_widths() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in [0x29, 0x2b, 0x31, 0x33] {
            for branch in [0xe2, 0xe3] {
                let code = zero_code(opcode, &[], branch);
                let result = disasm::analyze(&code, architecture, 0, 0x1000);
                assert_eq!(result.opaque_predicates.len(), 1);
                let proof = result.opaque_predicates[0];
                assert!(proof.taken); // zero wraps on LOOP; JCXZ tests zero.
                assert_eq!(
                    result
                        .cfg_edges
                        .iter()
                        .filter(|e| e.source == proof.branch_address)
                        .count(),
                    2
                );
                assert_eq!(
                    result
                        .deobfuscated_cfg_edges
                        .iter()
                        .filter(|e| e.source == proof.branch_address)
                        .count(),
                    1
                );
                assert_eq!(result.score, 0);
            }
            let mut code = zero_code(opcode, &[], 0xe3);
            // CMP ECX, 1; JB: subtracting one from zero sets carry.
            code.splice(2..4, [0x83, 0xf9, 1, 0x72, 1]);
            let result = disasm::analyze(&code, architecture, 0, 0);
            assert!(result.opaque_predicates[0].taken);
            assert_eq!(result.score, 0);
        }
    }
    let code = vigor_scanner::masked::decode(&[60, 107, 147, 61, 185, 91, 153, 153]);
    assert!(disasm::analyze(&code, Architecture::X86, 0, 0).opaque_predicates[0].taken);
    let code = zero_code(0x31, &[0x48], 0xe3);
    assert!(disasm::analyze(&code, Architecture::X64, 0, 0).opaque_predicates[0].taken);
}

#[test]
fn zero_proofs_reject_partial_registers_memory_other_registers_and_alternate_entries() {
    for architecture in [Architecture::X86, Architecture::X64] {
        let mut cases = vec![zero_code(0x30, &[], 0xe3), zero_code(0x31, &[0x66], 0xe3)];
        let mut different = zero_code(0x31, &[], 0xe3);
        different[1] = 0xc1;
        cases.push(different);
        let mut memory = zero_code(0x31, &[], 0xe3);
        memory[1] = 0x09;
        cases.push(memory);
        let mut entry = vec![0xeb, 2];
        entry.extend(zero_code(0x31, &[], 0xe3));
        cases.push(entry);
        let mut overwritten = zero_code(0x31, &[], 0xe3);
        overwritten.insert(2, 0x59); // POP counter, an unknown value.
        cases.push(overwritten);
        for code in cases {
            let result = disasm::analyze(&code, architecture, 0, 0);
            assert!(result.opaque_predicates.is_empty(), "{code:x?}");
            assert_eq!(result.cfg_edges, result.deobfuscated_cfg_edges);
        }
    }
    // REX.R and REX.B select different registers despite identical low bits.
    let code = zero_code(0x31, &[0x44], 0xe3);
    assert!(
        disasm::analyze(&code, Architecture::X64, 0, 0)
            .opaque_predicates
            .is_empty()
    );
}

#[test]
fn prefixed_flag_writes_interrupt_local_flag_proofs_and_all_prefixes_are_bounded() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in [0xf8, 0xf9, 0x9d, 0x9e] {
            let mut code = vigor_scanner::masked::decode(&[107, 154]);
            code.extend([0x66, opcode, 0x72, 1, 0xc3, 0xc3]);
            let result = disasm::analyze(&code, architecture, 0, 0);
            assert!(result.opaque_predicates.is_empty());
        }
        let mut code = vigor_scanner::masked::decode(&[213, 176, 34, 74, 154, 177, 177, 177, 177]);
        code.extend(zero_code(0x31, &[], 0xe3));
        for end in 0..=code.len() {
            let result = disasm::analyze(&code[..end], architecture, 0, 0);
            assert!(result.analyzed_bytes <= end);
            assert!(
                result
                    .instructions
                    .iter()
                    .all(|i| (1..=15).contains(&i.length)
                        && i.offset + u64::from(i.length) <= end as u64)
            );
            assert!(result.cfg_edges.iter().all(|e| matches!(
                e.kind,
                FlowKind::Jump | FlowKind::ConditionalJump | FlowKind::Call | FlowKind::Fallthrough
            )));
        }
        let mut state = 0x10203040u32;
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut mutated = code.clone();
            let at = state as usize % mutated.len();
            mutated[at] ^= (state >> 8) as u8 | 1;
            let result = disasm::analyze(&mutated, architecture, 0, 0);
            assert!(result.analyzed_bytes <= mutated.len());
            assert!(result.opaque_predicates.len() <= 128);
        }
    }
}

#[test]
fn repeated_zero_counter_proofs_share_the_existing_cap_and_stay_unscored() {
    let code = zero_code(0x31, &[], 0xe3).repeat(160);
    let result = disasm::analyze(&code, Architecture::X64, 0, 0);
    assert_eq!(result.opaque_predicates.len(), 128);
    assert_eq!(result.score, 0);
    assert!(result.findings.is_empty());
}
