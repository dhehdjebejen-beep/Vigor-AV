//! Shift folding uses inert encoded bytes and an independent bit-by-bit oracle.
use super::*;

fn shifted(width: u8, value: u64, group: u8, count: u8) -> Vec<u8> {
    let prefix: &[u8] = match width {
        2 => crate::masked_bytes!([60]),
        8 => crate::masked_bytes!([18]),
        _ => &[],
    };
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(if width == 1 {
        crate::masked_bytes!([234])
    } else {
        crate::masked_bytes!([226])
    });
    bytes.extend_from_slice(&value.to_le_bytes()[..usize::from(width)]);
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(if width == 1 {
        crate::masked_bytes!([154])
    } else {
        crate::masked_bytes!([155])
    });
    bytes.push(0xc0 | group << 3);
    bytes.push(count);
    bytes
}

#[test]
fn iteration55_shift_constants_match_an_independent_oracle_for_all_counts_and_widths() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for width in [1u8, 2, 4, 8] {
            if width == 8 && architecture == Architecture::X86 {
                continue;
            }
            let bits = u32::from(width) * 8;
            let mask = u64::MAX >> (64 - bits);
            let sign = 1u64 << (bits - 1);
            for value in [0, 1, mask, sign, sign - 1, 0x55] {
                for group in [4, 5, 7] {
                    for count in 0..=u8::MAX {
                        let mut expected = value & mask;
                        for _ in 0..(count & if width == 8 { 63 } else { 31 }) {
                            expected = match group {
                                4 => expected.wrapping_mul(2) & mask,
                                5 => expected >> 1,
                                _ => (expected >> 1) | (expected & sign),
                            };
                        }
                        let bytes = shifted(width, value, group, count);
                        let a = analyze(&bytes, architecture, 0, 0);
                        assert_eq!(a.instructions.len(), 2);
                        assert_eq!(
                            a.instructions[1].writes_register,
                            Some((0, expected, width)),
                            "{architecture:?} width={width} group={group} count={count} value={value}"
                        );
                        assert_eq!(a.score, 0);
                        assert!(a.findings.is_empty());
                    }
                }
            }
        }
    }
}

#[test]
fn iteration55_shifted_register_targets_resolve_but_alternate_entries_and_clobbers_do_not() {
    let prefix = crate::masked_bytes!([226, 122, 122, 90, 90, 139, 178]);
    for architecture in [Architecture::X86, Architecture::X64] {
        for (lead, middle, resolves) in [
            (&[][..], &[][..], true),
            (crate::masked_bytes!([46, 95]), &[][..], false),
            (&[][..], crate::masked_bytes!([10]), false),
        ] {
            let mut code = lead.to_vec();
            code.extend_from_slice(prefix);
            code.extend_from_slice(middle);
            let branch_offset = code.len() as u64;
            code.extend_from_slice(crate::masked_bytes!([165, 186]));
            code.extend(std::iter::repeat_n(
                crate::masked_bytes!([153])[0],
                17 - code.len(),
            ));
            let a = analyze(&code, architecture, 40, 0x1000);
            let branch = a
                .instructions
                .iter()
                .find(|i| i.offset == branch_offset)
                .unwrap();
            assert_eq!(branch.branch_target, resolves.then_some(0x1010));
            assert_eq!(a.score, 0);
            assert!(a.findings.is_empty());
        }
    }
}

#[test]
fn iteration55_shifts_do_not_guess_variable_counts_memory_widths_or_locked_operations() {
    let mov = crate::masked_bytes!([226, 122, 122, 90, 90]);
    for operation in [
        crate::masked_bytes!([137, 178]),      // unknown CL
        crate::masked_bytes!([139, 114]),      // memory operand
        crate::masked_bytes!([60, 139, 178]),  // mismatched width
        crate::masked_bytes!([170, 139, 178]), // invalid LOCK
        crate::masked_bytes!([139, 130]),      // carry-dependent rotate
    ] {
        let mut code = mov.to_vec();
        code.extend_from_slice(operation);
        code.extend_from_slice(crate::masked_bytes!([165, 186, 153]));
        let a = analyze(&code, Architecture::X64, 0, 0x1000);
        assert_eq!(
            a.instructions
                .iter()
                .find(|i| i.indirect_register.is_some())
                .unwrap()
                .branch_target,
            None
        );
        assert_eq!(
            a.instructions[a.instructions.len() - 3].writes_register,
            None
        );
        assert_eq!(a.score, 0);
    }
}

#[test]
fn iteration55_hash_loop_proofs_do_not_cross_a_transfer_or_exceed_the_loop_budget() {
    for separator in [
        &[][..],
        crate::masked_bytes!([153]),
        crate::masked_bytes!([178, 90, 90, 90, 90]),
        crate::masked_bytes!([177, 90]),
        crate::masked_bytes!([46, 90]),
    ] {
        let mut bytes = crate::masked_bytes!([137, 146, 91, 146]).to_vec();
        bytes.extend_from_slice(separator);
        let displacement = -(bytes.len() as i8 + 2);
        bytes.extend_from_slice(crate::masked_bytes!([47]));
        bytes.push(displacement as u8);
        let a = analyze(&bytes, Architecture::X64, 100, 0x1000);
        assert_eq!(
            a.api_hash_offsets,
            if separator.is_empty() {
                vec![100]
            } else {
                vec![]
            }
        );
        if !separator.is_empty() {
            assert_eq!(a.score, 0);
        }
    }
    let mut bytes = crate::masked_bytes!([137, 146, 91, 146]).to_vec();
    bytes.extend(std::iter::repeat_n(
        crate::masked_bytes!([10])[0],
        MAX_DECRYPT_LOOP_INSTRUCTIONS,
    ));
    bytes.extend_from_slice(crate::masked_bytes!([85, 223]));
    bytes.extend_from_slice(&(-(bytes.len() as i32 + 4)).to_le_bytes());
    assert!(
        analyze(&bytes, Architecture::X64, 0, 0)
            .api_hash_offsets
            .is_empty()
    );
}

#[test]
fn iteration55_implicit_rotate_counts_are_known_and_shifted_hash_constants_are_detected() {
    let ordinary = crate::masked_bytes!([139, 146, 91, 146, 47, 160]);
    let a = analyze(ordinary, Architecture::X64, 0, 0);
    assert_eq!(a.instructions[0].immediate, Some(1));
    assert!(a.api_hash_offsets.is_empty());
    assert_eq!(a.score, 0);
    let folded = crate::masked_bytes!([226, 80, 112, 90, 90, 139, 178, 153]);
    let a = analyze(folded, Architecture::X64, 21, 0);
    assert_eq!(a.api_hash_offsets, [26]);
    assert!(a.findings.iter().any(|f| f.rule_id == "disasm.api_hashing"));
}
