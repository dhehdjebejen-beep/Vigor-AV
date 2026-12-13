//! Inert, XOR-masked instruction fixtures; scanned code is never executed.
use vigor_scanner::disasm::{Architecture, FlowKind, analyze};

fn transfer(prefix: &[u8], displacement: i32, suffix: &[u8]) -> Vec<u8> {
    let mut code = prefix.to_vec();
    code.extend_from_slice(&displacement.to_le_bytes());
    code.extend_from_slice(suffix);
    code
}

#[test]
fn rip_relative_lea_recovers_forward_backward_and_extended_register_targets() {
    for displacement in -65..=64 {
        if (-7..=1).contains(&displacement) {
            continue;
        }
        let mut code = vec![0xc3; 64];
        code.extend(transfer(
            vigor_scanner::masked_bytes!([18, 215, 95]),
            displacement,
            vigor_scanner::masked_bytes!([165, 186]),
        ));
        code.extend(std::iter::repeat_n(0xc3, 66));
        let a = analyze(&code, Architecture::X64, 90, 0x1_0000_1000);
        let branch = a.instructions.iter().find(|i| i.offset == 71).unwrap();
        let target = (0x1_0000_1000i64 + 71 + i64::from(displacement)) as u64;
        assert_eq!(branch.branch_target, Some(target), "{displacement}");
        assert!(
            a.cfg_edges
                .iter()
                .any(|e| e.source == branch.address && e.target == target)
        );
        assert_eq!(a.score, 0);
        assert!(a.findings.is_empty());
    }
    for (prefix, suffix) in [
        (
            vigor_scanner::masked_bytes!([22, 215, 87]),
            vigor_scanner::masked_bytes!([27, 165, 187, 153]),
        ),
        (
            vigor_scanner::masked_bytes!([18, 215, 95]),
            vigor_scanner::masked_bytes!([165, 138, 202, 153]),
        ),
        (
            vigor_scanner::masked_bytes!([215, 95]),
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        ),
        (
            vigor_scanner::masked_bytes!([61, 18, 215, 95]),
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        ),
        (
            vigor_scanner::masked_bytes!([63, 18, 215, 95]),
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        ),
    ] {
        let code = transfer(prefix, 3, suffix);
        let a = analyze(&code, Architecture::X64, 0, 0x1000);
        let branch = a
            .instructions
            .iter()
            .find(|i| {
                i.flow
                    .is_some_and(|f| matches!(f, FlowKind::Call | FlowKind::Jump))
            })
            .unwrap();
        assert_eq!(branch.branch_target, Some(0x1000 + prefix.len() as u64 + 7));
        assert_eq!(a.score, 0);
    }
}

#[test]
fn lea_proofs_reject_memory_bases_truncated_widths_invalid_prefixes_and_alternate_entries() {
    for prefix in [
        vigor_scanner::masked_bytes!([18, 215, 218]), // RAX-dependent address
        vigor_scanner::masked_bytes!([18, 209, 95]),  // memory read, not address computation
        vigor_scanner::masked_bytes!([60, 215, 95]),  // only AX is written
        vigor_scanner::masked_bytes!([170, 18, 215, 95]), // LOCK is invalid on LEA
    ] {
        let code = transfer(
            prefix,
            3,
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        );
        assert_eq!(
            analyze(&code, Architecture::X64, 0, 0x1000)
                .instructions
                .iter()
                .find(|i| i.flow == Some(FlowKind::Jump))
                .unwrap()
                .branch_target,
            None
        );
    }
    let code = transfer(
        vigor_scanner::masked_bytes!([18, 215, 95]),
        3,
        vigor_scanner::masked_bytes!([165, 186, 202, 153]),
    );
    let a = analyze(&code, Architecture::X86, 0, 0x1000);
    assert_eq!(
        a.instructions
            .iter()
            .find(|i| i.flow == Some(FlowKind::Jump))
            .unwrap()
            .branch_target,
        None
    );
    for prefix in [
        vigor_scanner::masked_bytes!([215, 95]),
        vigor_scanner::masked_bytes!([61, 18, 215, 95]),
    ] {
        let code = transfer(
            prefix,
            3,
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        );
        let a = analyze(&code, Architecture::X64, 0, 0x1_0000_1000);
        assert_eq!(
            a.instructions
                .iter()
                .find(|i| i.flow == Some(FlowKind::Jump))
                .unwrap()
                .branch_target,
            None
        );
    }
    let code = vigor_scanner::masked_bytes!([177, 93, 18, 215, 95, 88, 90, 90, 90, 165, 186, 153]);
    let a = analyze(code, Architecture::X64, 0, 0x1000);
    assert_eq!(
        a.instructions
            .iter()
            .find(|i| i.offset == 9)
            .unwrap()
            .branch_target,
        None
    );
    let a = analyze(
        vigor_scanner::masked_bytes!([63, 18, 215, 94, 127, 58, 90, 90, 90, 153]),
        Architecture::X64,
        0,
        0,
    );
    assert!(a.peb_teb_offsets.is_empty(), "LEA ignores segment bases");
    assert_eq!(a.score, 0);
}

#[test]
fn lea_constants_feed_local_flag_proofs_without_adding_a_threat_score() {
    let a = analyze(
        vigor_scanner::masked_bytes!([215, 95, 90, 90, 90, 90, 217, 162, 92, 47, 91, 202, 153]),
        Architecture::X64,
        17,
        0,
    );
    assert_eq!(a.opaque_predicates.len(), 1);
    assert!(!a.opaque_predicates[0].taken);
    assert_eq!(a.score, 0);
}

#[test]
fn equivalent_hash_rotations_obey_hardware_count_masks_and_operand_widths() {
    for count in 0u8..=255 {
        for (prefix, width, modes) in [
            (
                vigor_scanner::masked_bytes!([155]),
                32,
                &[Architecture::X86, Architecture::X64][..],
            ),
            (
                vigor_scanner::masked_bytes!([18, 155]),
                64,
                &[Architecture::X64][..],
            ),
        ] {
            for (operand, left) in [(0xc0, true), (0xc8, false)] {
                let mut code = prefix.to_vec();
                code.extend_from_slice(&[operand, count]);
                if width == 64 {
                    code.extend_from_slice(vigor_scanner::masked_bytes!([18]));
                }
                code.extend_from_slice(vigor_scanner::masked_bytes!([91, 146, 153]));
                let effective = u32::from(count) & (width - 1);
                let expected = effective == if left { width - 13 } else { 13 };
                for &mode in modes {
                    let a = analyze(&code, mode, 71, 0x1000);
                    assert_eq!(
                        !a.api_hash_offsets.is_empty(),
                        expected,
                        "{width} {left} {count}"
                    );
                    if expected {
                        assert_eq!(a.api_hash_offsets, [71]);
                    } else {
                        assert_eq!(a.score, 0);
                    }
                }
            }
        }
    }
    for code in [
        vigor_scanner::masked_bytes!([60, 155, 146, 87, 60, 91, 146, 153]),
        vigor_scanner::masked_bytes!([154, 146, 87, 90, 146, 153]),
        vigor_scanner::masked_bytes!([155, 154, 73, 91, 145, 153]), // different accumulator
        vigor_scanner::masked_bytes!([155, 154, 73, 107, 154, 91, 146, 153]), // clobbered accumulator
        vigor_scanner::masked_bytes!([155, 82, 87, 91, 146, 153]),            // memory rotation
    ] {
        assert!(
            analyze(code, Architecture::X64, 0, 0)
                .api_hash_offsets
                .is_empty()
        );
    }
}

fn capabilities(separator: &[u8]) -> Vec<u8> {
    let mut code = vigor_scanner::masked_bytes!([63, 18, 209, 94, 127, 58, 90, 90, 90]).to_vec();
    code.extend_from_slice(separator);
    code.extend_from_slice(vigor_scanner::masked_bytes!([
        155, 154, 105, 91, 146, 107, 154, 155, 154, 91, 177, 163
    ]));
    code
}

#[test]
fn normalized_hashes_corroborate_shellcode_but_do_not_join_separate_functions() {
    let a = analyze(&capabilities(&[]), Architecture::X64, 23, 0x1000);
    assert_eq!(a.api_hash_offsets, [32]);
    assert!(
        a.findings
            .iter()
            .any(|f| f.rule_id == "disasm.shellcode_loader")
    );
    for separator in [
        vigor_scanner::masked_bytes!([153]),
        vigor_scanner::masked_bytes!([178, 90, 90, 90, 90]),
    ] {
        let a = analyze(&capabilities(separator), Architecture::X64, 23, 0x1000);
        assert!(!a.api_hash_offsets.is_empty());
        assert!(!a.decrypt_loop_offsets.is_empty());
        assert!(
            !a.findings
                .iter()
                .any(|f| f.rule_id == "disasm.shellcode_loader")
        );
    }
}

#[test]
fn new_address_proofs_and_hash_encodings_remain_bounded_under_truncation_and_mutation() {
    for bytes in [
        transfer(
            vigor_scanner::masked_bytes!([18, 215, 95]),
            3,
            vigor_scanner::masked_bytes!([165, 186, 202, 153]),
        ),
        capabilities(&[]),
    ] {
        for step in 0..1024 {
            let mut mutation = bytes.clone();
            mutation[step % bytes.len()] ^= (step / bytes.len()) as u8;
            mutation.truncate(step % (bytes.len() + 1));
            for mode in [Architecture::X86, Architecture::X64] {
                let a = analyze(&mutation, mode, u64::MAX - 2, u64::MAX - 2);
                assert!(a.analyzed_bytes <= mutation.len());
                assert!(
                    a.instructions
                        .iter()
                        .all(|i| i.offset + u64::from(i.length) <= mutation.len() as u64)
                );
                assert!(a.api_hash_offsets.len() <= 128);
                assert!(a.score <= 100);
            }
        }
    }
}
