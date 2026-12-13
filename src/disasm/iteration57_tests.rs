//! Encoded scalar operations are inert; exact local proofs retain entry guards.
use super::*;

fn move_value(width: u8, value: u64) -> Vec<u8> {
    let mut code = match width {
        2 => crate::masked_bytes!([60]).to_vec(),
        8 => crate::masked_bytes!([18]).to_vec(),
        _ => Vec::new(),
    };
    code.extend_from_slice(if width == 1 {
        crate::masked_bytes!([234])
    } else {
        crate::masked_bytes!([226])
    });
    code.extend_from_slice(&value.to_le_bytes()[..usize::from(width)]);
    code
}

fn operation(width: u8, group: u8) -> Vec<u8> {
    let mut code = match width {
        2 => crate::masked_bytes!([60]).to_vec(),
        8 => crate::masked_bytes!([18]).to_vec(),
        _ => Vec::new(),
    };
    if group == 0 {
        code.extend_from_slice(crate::masked_bytes!([85, 146]));
    } else {
        code.extend_from_slice(if width == 1 {
            crate::masked_bytes!([172])
        } else {
            crate::masked_bytes!([173])
        });
        code.push(0xc0 | group << 3);
    }
    code
}

fn reversed(value: u64, width: u8) -> u64 {
    value.to_le_bytes()[..usize::from(width)]
        .iter()
        .fold(0, |v, byte| (v << 8) | u64::from(*byte))
}

#[test]
fn iteration57_scalar_folding_matches_independent_width_oracles_without_scoring_routine_code() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for width in [1, 2, 4, 8] {
            if width == 8 && architecture == Architecture::X86 {
                continue;
            }
            let mask = u64::MAX >> (64 - u32::from(width) * 8);
            for group in [0, 2, 3] {
                if group == 0 && width < 4 {
                    continue;
                }
                for value in (0..=255).chain([mask, mask >> 1, 0x1122_3344_5566_7788 & mask]) {
                    let expected = match group {
                        0 => reversed(value, width),
                        2 => mask - value,
                        _ => ((u128::from(mask) + 1 - u128::from(value)) & u128::from(mask)) as u64,
                    };
                    let mut code = move_value(width, value);
                    code.extend(operation(width, group));
                    let result = analyze(&code, architecture, 0, 0x1000);
                    assert_eq!(result.instructions.len(), 2);
                    assert_eq!(
                        result.instructions[1].writes_register,
                        Some((0, expected, width)),
                        "{architecture:?} {width} {group} {value:x}"
                    );
                    assert_eq!(result.score, 0);
                    assert!(result.findings.is_empty());
                }
            }
        }
    }
}

#[test]
fn iteration57_transformed_internal_targets_preserve_original_and_simplified_cfg_evidence() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for group in [0, 2, 3] {
            let target = 0x1018u32;
            let initial = match group {
                0 => target.swap_bytes(),
                2 => !target,
                _ => target.wrapping_neg(),
            };
            for (lead, middle, resolves) in [
                (&[][..], &[][..], true),
                (crate::masked_bytes!([46, 95]), &[][..], false),
                (&[][..], crate::masked_bytes!([10]), false),
            ] {
                let mut code = lead.to_vec();
                code.extend(move_value(4, u64::from(initial)));
                code.extend(operation(4, group));
                code.extend_from_slice(middle);
                let offset = code.len() as u64;
                code.extend_from_slice(crate::masked_bytes!([165, 186]));
                code.extend(std::iter::repeat_n(
                    crate::masked_bytes!([153])[0],
                    25 - code.len(),
                ));
                let result = analyze(&code, architecture, 80, 0x1000);
                let branch = result
                    .instructions
                    .iter()
                    .find(|i| i.offset == offset)
                    .unwrap();
                assert_eq!(branch.branch_target, resolves.then_some(u64::from(target)));
                assert_eq!(
                    result
                        .cfg_edges
                        .iter()
                        .any(|e| e.source == branch.address && e.target == u64::from(target)),
                    resolves
                );
                assert_eq!(result.score, 0);
                assert!(result.findings.is_empty());
            }
        }
    }
}

#[test]
fn iteration57_scalar_proofs_reject_memory_partial_width_locks_and_unknown_writes() {
    for suffix in [
        crate::masked_bytes!([173, 74]),       // NOT memory
        crate::masked_bytes!([173, 66]),       // NEG memory
        crate::masked_bytes!([172, 138]),      // NOT low byte
        crate::masked_bytes!([60, 173, 138]),  // NOT low word
        crate::masked_bytes!([60, 85, 146]),   // undefined 16-bit BSWAP
        crate::masked_bytes!([170, 85, 146]),  // invalid LOCK BSWAP
        crate::masked_bytes!([170, 173, 138]), // invalid LOCK NOT
        crate::masked_bytes!([170, 173, 130]), // invalid LOCK NEG
        crate::masked_bytes!([10, 85, 146]),   // unknown register write
    ] {
        let mut code = move_value(4, 0x1810_0000);
        code.extend_from_slice(suffix);
        code.extend_from_slice(crate::masked_bytes!([165, 186, 153]));
        let result = analyze(&code, Architecture::X64, 0, 0x1000);
        assert_eq!(
            result
                .instructions
                .iter()
                .find(|i| i.indirect_register.is_some())
                .unwrap()
                .branch_target,
            None
        );
        assert_eq!(result.score, 0);
    }
    // AH and R8B are distinct from AL. REX.B extends BSWAP's embedded register.
    for (initial, suffix, register, expected, width) in [
        (
            crate::masked_bytes!([238, 91]),
            crate::masked_bytes!([172, 142]),
            16,
            254,
            1,
        ),
        (
            crate::masked_bytes!([27, 234, 91]),
            crate::masked_bytes!([27, 172, 138]),
            8,
            254,
            1,
        ),
        (
            crate::masked_bytes!([27, 226, 91, 90, 90, 90]),
            crate::masked_bytes!([27, 85, 146]),
            8,
            0x0100_0000,
            4,
        ),
    ] {
        let mut code = initial.to_vec();
        code.extend_from_slice(suffix);
        let result = analyze(&code, Architecture::X64, 0, 0);
        assert_eq!(
            result.instructions[1].writes_register,
            Some((register, expected, width))
        );
        assert_eq!(result.score, 0);
    }
}

#[test]
fn iteration57_transformed_hash_constants_and_counter_proofs_remain_bounded() {
    for group in [0, 2, 3] {
        let expected = 0xedb8_8320u32;
        let initial = match group {
            0 => expected.swap_bytes(),
            2 => !expected,
            _ => expected.wrapping_neg(),
        };
        let mut code = move_value(4, u64::from(initial));
        code.extend(operation(4, group));
        let result = analyze(&code, Architecture::X64, 80, 0x1000);
        assert_eq!(result.api_hash_offsets, [85]);
        // Correlate an exact transformed value with a CMP/JZ proof.
        let mut code = move_value(4, u64::from(!1u32));
        code.extend(operation(4, 2));
        code.extend_from_slice(crate::masked_bytes!([217, 162, 91, 46, 90, 153]));
        let result = analyze(&code, Architecture::X64, 0, 0x1000);
        assert_eq!(result.opaque_predicates.len(), 1);
        assert!(result.opaque_predicates[0].taken);
        assert_eq!(result.score, 0);
        assert!(
            !result
                .deobfuscated_cfg_edges
                .iter()
                .any(|e| e.kind == FlowKind::Fallthrough)
        );
    }
    let mut code = Vec::new();
    for _ in 0..(MAX_FEATURE_LOCATIONS + 8) {
        code.extend(move_value(4, u64::from(!5381u32)));
        code.extend(operation(4, 2));
    }
    let result = analyze(&code, Architecture::X64, 0, 0x1000);
    assert_eq!(result.api_hash_offsets.len(), MAX_FEATURE_LOCATIONS);
}
