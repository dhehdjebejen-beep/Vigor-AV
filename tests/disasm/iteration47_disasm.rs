//! Inert masked code; targets are never executed or dereferenced.
use vigor_scanner::disasm::{Architecture, FlowKind, analyze};

fn transfer(padding: usize, operand: &[u8]) -> Vec<u8> {
    let mut code = vigor_scanner::masked_bytes!([226]).to_vec();
    let target = 0x1000u32 + 5 + padding as u32 + operand.len() as u32;
    code.extend_from_slice(&target.to_le_bytes());
    code.extend(std::iter::repeat_n(0x90, padding));
    code.extend_from_slice(operand);
    code.extend_from_slice(vigor_scanner::masked_bytes!([153]));
    code
}

#[test]
fn exact_constant_indirect_jumps_and_calls_reach_internal_boundaries_without_scoring() {
    for operand in [
        vigor_scanner::masked_bytes!([165, 186]),
        vigor_scanner::masked_bytes!([165, 138]),
    ] {
        for padding in [0, 1, 7] {
            let code = transfer(padding, operand);
            for architecture in [Architecture::X86, Architecture::X64] {
                let a = analyze(&code, architecture, 90, 0x1000);
                let branch = &a.instructions[a.instructions.len() - 2];
                assert_eq!(branch.branch_target, Some(0x1000 + code.len() as u64 - 1));
                let edge = a
                    .cfg_edges
                    .iter()
                    .find(|e| e.source == branch.address)
                    .unwrap();
                assert_eq!(edge.target, branch.branch_target.unwrap());
                assert_eq!(edge.kind, branch.flow.unwrap());
                assert_eq!(
                    a.cfg_edges
                        .iter()
                        .filter(|e| e.source == branch.address && e.kind == FlowKind::Fallthrough)
                        .count(),
                    usize::from(branch.flow == Some(FlowKind::Call))
                );
                assert!(
                    a.basic_blocks
                        .iter()
                        .any(|b| b.start == code.len() as u64 - 1)
                );
                assert_eq!(a.score, 0);
                assert!(a.findings.is_empty());
            }
        }
    }
}

#[test]
fn arithmetic_and_copies_recover_masked_targets_in_both_modes_and_extended_registers() {
    let mut code = vigor_scanner::masked_bytes!([226]).to_vec();
    code.extend_from_slice(&(0x100eu32 ^ 0x12345678).to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([111]));
    code.extend_from_slice(&0x12345678u32.to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([211, 155, 165, 187, 153]));
    for architecture in [Architecture::X86, Architecture::X64] {
        let a = analyze(&code, architecture, 0, 0x1000);
        assert_eq!(
            a.instructions[a.instructions.len() - 2].branch_target,
            Some(0x100e)
        );
        assert_eq!(a.score, 0);
    }
    let base = 0x1_0000_0000u64;
    let mut code = vigor_scanner::masked_bytes!([19, 226]).to_vec();
    code.extend_from_slice(&(base + 16).to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([
        19, 217, 154, 91, 27, 165, 186, 153
    ]));
    let a = analyze(&code, Architecture::X64, 0, base);
    assert_eq!(
        a.instructions[a.instructions.len() - 2].branch_target,
        Some(base + 17)
    );
    assert_eq!(a.score, 0);
}

#[test]
fn indirect_resolution_rejects_memory_far_partial_width_unknown_and_alternate_entry_operands() {
    for operand in [
        vigor_scanner::masked_bytes!([165, 187]),
        vigor_scanner::masked_bytes!([165, 122]),
        vigor_scanner::masked_bytes!([165, 178]),
        vigor_scanner::masked_bytes!([60, 165, 186]),
        vigor_scanner::masked_bytes!([165, 154, 165, 186]),
        vigor_scanner::masked_bytes!([10, 165, 186]),
        vigor_scanner::masked_bytes!([177, 90, 165, 186]),
    ] {
        let code = transfer(0, operand);
        for architecture in [Architecture::X86, Architecture::X64] {
            let a = analyze(&code, architecture, 0, 0x1000);
            assert!(
                a.instructions
                    .iter()
                    .filter(|i| i.kind == vigor_scanner::disasm::InstructionKind::Jump)
                    .all(|i| i.branch_target.is_none()
                        || i.length == 2 && i.address == 0x1005 && operand[0] == 0xeb)
            );
        }
    }
    for head in [
        vigor_scanner::masked_bytes!([60, 226, 92, 74]),
        vigor_scanner::masked_bytes!([234, 92]),
    ] {
        let mut code = head.to_vec();
        code.extend_from_slice(vigor_scanner::masked_bytes!([165, 186, 153]));
        assert!(
            analyze(&code, Architecture::X64, 0, 0x1000)
                .instructions
                .iter()
                .filter(|i| i.flow == Some(FlowKind::Jump))
                .all(|i| i.branch_target.is_none())
        );
    }
    // The direct branch bypasses the constant producer and enters at JMP.
    let mut code = vigor_scanner::masked_bytes!([177, 95, 226]).to_vec();
    code.extend_from_slice(&0x1009u32.to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([165, 186, 153]));
    let a = analyze(&code, Architecture::X64, 0, 0x1000);
    assert_eq!(a.instructions[2].branch_target, None);
    let code = transfer(8, vigor_scanner::masked_bytes!([165, 186]));
    assert_eq!(
        analyze(&code, Architecture::X64, 0, 0x1000).instructions[9].branch_target,
        None
    );
    // The value points into an operand rather than an instruction boundary.
    let code = vigor_scanner::masked_bytes!([226, 88, 74, 90, 90, 165, 186, 153]);
    assert_eq!(
        analyze(code, Architecture::X64, 0, 0x1000).instructions[1].branch_target,
        None
    );
}

#[test]
fn candidate_targets_invalidate_each_others_bypassed_producers_and_later_flag_proofs() {
    let code = vigor_scanner::masked_bytes!([
        226, 86, 74, 90, 90, 111, 90, 90, 90, 90, 165, 186, 153, 227, 80, 74, 90, 90, 165, 187, 153
    ]);
    let a = analyze(code, Architecture::X64, 0, 0x1000);
    assert_eq!(
        a.instructions
            .iter()
            .find(|i| i.address == 0x100a)
            .unwrap()
            .branch_target,
        None
    );
    assert_eq!(
        a.instructions
            .iter()
            .find(|i| i.address == 0x1012)
            .unwrap()
            .branch_target,
        Some(0x100a)
    );
    // The recovered entry bypasses ECX's write and enters its CMP directly.
    let code = vigor_scanner::masked_bytes!([
        226, 86, 74, 90, 90, 165, 186, 227, 91, 90, 90, 90, 217, 163, 88, 47, 91, 202, 153
    ]);
    let a = analyze(code, Architecture::X64, 0, 0x1000);
    assert_eq!(a.instructions[1].branch_target, Some(0x100c));
    assert!(a.opaque_predicates.is_empty());
    assert_eq!(a.score, 0);
}

#[test]
fn rotate_hash_checks_cross_padding_but_never_a_possible_clobber() {
    for middle in [
        vigor_scanner::masked_bytes!([]),
        vigor_scanner::masked_bytes!([202, 60, 202]),
    ] {
        let mut code = vigor_scanner::masked_bytes!([155, 146, 87]).to_vec();
        code.extend_from_slice(middle);
        code.extend_from_slice(vigor_scanner::masked_bytes!([91, 146, 153]));
        assert_eq!(
            analyze(&code, Architecture::X64, 50, 0).api_hash_offsets,
            [50]
        );
    }
    for middle in [
        vigor_scanner::masked_bytes!([107, 154]),
        vigor_scanner::masked_bytes!([226, 90, 90, 90, 90]),
        vigor_scanner::masked_bytes!([211, 138]),
        vigor_scanner::masked_bytes!([165, 154]),
        vigor_scanner::masked_bytes!([10]),
        vigor_scanner::masked_bytes!([155, 146, 91]),
    ] {
        let mut code = vigor_scanner::masked_bytes!([155, 146, 87]).to_vec();
        code.extend_from_slice(middle);
        code.extend_from_slice(vigor_scanner::masked_bytes!([91, 146, 153]));
        let a = analyze(&code, Architecture::X64, 0, 0);
        assert!(a.api_hash_offsets.is_empty(), "{a:?}");
        assert_eq!(a.score, 0);
    }
}

#[test]
fn recovered_targets_survive_prefix_truncation_and_deterministic_mutation() {
    let code = transfer(7, vigor_scanner::masked_bytes!([165, 186]));
    for step in 0..1024 {
        let mut bytes = code.clone();
        let at = step % bytes.len();
        bytes[at] ^= (step / code.len()) as u8;
        bytes.truncate(step % (code.len() + 1));
        for architecture in [Architecture::X86, Architecture::X64] {
            let a = analyze(&bytes, architecture, u64::MAX - 5, 0x1000);
            assert!(a.analyzed_bytes <= bytes.len());
            assert!(
                a.instructions
                    .iter()
                    .all(|i| i.offset + u64::from(i.length) <= bytes.len() as u64)
            );
            assert!(a.score <= 100);
            assert!(a.opaque_predicates.len() <= 128);
        }
    }
}
