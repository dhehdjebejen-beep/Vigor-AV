//! Inert XOR-masked instruction fixtures; no scanned bytes are executed.
use vigor_scanner::disasm::{Architecture, FlowKind, analyze};

#[test]
fn arithmetic_and_register_copies_prove_byte_values_exhaustively() {
    for value in 0u8..=255 {
        for operand in [0u8, 1, 127, 128, 255] {
            let mut code = vigor_scanner::masked_bytes!([234]).to_vec();
            code.push(value);
            code.extend_from_slice(vigor_scanner::masked_bytes!([118]));
            code.push(operand);
            code.extend_from_slice(vigor_scanner::masked_bytes!([
                126, 164, 86, 91, 210, 155, 218, 163
            ]));
            code.push((value.wrapping_sub(operand) & 0xfe) | 1);
            code.extend_from_slice(vigor_scanner::masked_bytes!([47, 91, 202, 153]));
            for mode in [Architecture::X86, Architecture::X64] {
                let a = analyze(&code, mode, 70, 0x4000);
                assert_eq!(a.opaque_predicates.len(), 1, "{value} - {operand}");
                assert!(!a.opaque_predicates[0].taken);
                let branch = a.opaque_predicates[0].branch_address;
                assert!(
                    a.cfg_edges
                        .iter()
                        .any(|e| e.source == branch && e.kind == FlowKind::ConditionalJump)
                );
                assert!(
                    !a.deobfuscated_cfg_edges
                        .iter()
                        .any(|e| e.source == branch && e.kind == FlowKind::ConditionalJump)
                );
                assert_eq!(a.score, 0);
            }
        }
    }
}

#[test]
fn copied_register_hash_seed_has_real_offset_and_implicit_rotates_preserve_width() {
    // A masked seed is copied EAX -> ECX before recovering the hash constant.
    let mut code = vigor_scanner::masked_bytes!([226]).to_vec();
    code.extend_from_slice(&(5381u32 ^ 0x12345678).to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([211, 155, 219, 171]));
    code.extend_from_slice(&0x12345678u32.to_le_bytes());
    code.extend_from_slice(vigor_scanner::masked_bytes!([153]));
    for mode in [Architecture::X86, Architecture::X64] {
        let a = analyze(&code, mode, 500, 0x1000);
        assert_eq!(a.api_hash_offsets, [507]);
        assert_eq!(a.findings[0].offset, Some(507));
    }
    for value in 0u8..=255 {
        let mut code = vigor_scanner::masked_bytes!([238]).to_vec();
        code.push(value);
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            138, 158, 138, 150, 210, 187, 218, 163
        ]));
        code.push(value);
        code.extend_from_slice(vigor_scanner::masked_bytes!([47, 91, 202, 153]));
        let a = analyze(&code, Architecture::X64, 0, 0);
        assert_eq!(a.opaque_predicates.len(), 1);
        assert!(!a.opaque_predicates[0].taken);
        assert_eq!(a.score, 0);
    }
}

#[test]
fn copies_and_arithmetic_never_cross_unknown_values_widths_or_alternate_entries() {
    for middle in [
        vigor_scanner::masked_bytes!([210, 139]),
        vigor_scanner::masked_bytes!([60, 211, 155]),
        vigor_scanner::masked_bytes!([210, 91]),
        vigor_scanner::masked_bytes!([26, 210, 187]),
    ] {
        let mut code = vigor_scanner::masked_bytes!([238, 89]).to_vec();
        code.extend_from_slice(middle);
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            218, 179, 91, 218, 163, 88, 47, 91, 202, 153
        ]));
        assert!(
            analyze(&code, Architecture::X64, 0, 0)
                .opaque_predicates
                .is_empty()
        );
    }
    // Direct entry at the copy bypasses the producer.
    let code = vigor_scanner::masked_bytes!([
        177, 88, 234, 89, 210, 155, 218, 179, 91, 218, 163, 88, 47, 91, 202, 153
    ]);
    assert!(
        analyze(code, Architecture::X64, 0, 0)
            .opaque_predicates
            .is_empty()
    );
}

#[test]
fn hash_rotate_add_requires_same_register_width_and_unambiguous_entry() {
    let good = vigor_scanner::masked_bytes!([155, 146, 87, 91, 130, 153]);
    assert_eq!(
        analyze(good, Architecture::X64, 50, 0).api_hash_offsets,
        [50]
    );
    for code in [
        vigor_scanner::masked_bytes!([155, 146, 87, 91, 153, 153]),
        vigor_scanner::masked_bytes!([155, 146, 87, 18, 91, 130, 153]),
        vigor_scanner::masked_bytes!([155, 146, 87, 90, 130, 153]),
        vigor_scanner::masked_bytes!([155, 82, 87, 91, 130, 153]),
        vigor_scanner::masked_bytes!([177, 89, 155, 146, 87, 91, 130, 153]),
    ] {
        let a = analyze(code, Architecture::X64, 0, 0);
        assert!(a.api_hash_offsets.is_empty());
        assert_eq!(a.score, 0);
    }
}

#[test]
fn backward_decoder_correlation_rejects_intervening_control_transfers() {
    for barrier in [
        vigor_scanner::masked_bytes!([153]),
        vigor_scanner::masked_bytes!([177, 90]),
        vigor_scanner::masked_bytes!([165, 138]),
    ] {
        let mut code = vigor_scanner::masked_bytes!([107, 154]).to_vec();
        code.extend_from_slice(barrier);
        code.extend_from_slice(vigor_scanner::masked_bytes!([155, 154, 91, 177]));
        code.push((-(code.len() as i8 + 1)) as u8);
        let a = analyze(&code, Architecture::X64, 0, 0);
        assert!(a.decrypt_loop_offsets.is_empty());
        assert_eq!(a.score, 0);
    }
}

#[test]
fn extended_copies_sign_extension_and_operand_sizes_are_conservative() {
    for (code, mode) in [
        (
            vigor_scanner::masked_bytes!([
                19, 226, 89, 90, 90, 90, 90, 90, 90, 90, 23, 211, 155, 19, 217, 179, 91, 19, 217,
                163, 88, 47, 91, 202, 153
            ]),
            Architecture::X64,
        ),
        (
            vigor_scanner::masked_bytes!([
                60, 226, 89, 90, 60, 209, 146, 60, 217, 147, 94, 60, 217, 163, 93, 47, 91, 202, 153
            ]),
            Architecture::X86,
        ),
        (
            vigor_scanner::masked_bytes!([
                18, 157, 154, 165, 165, 165, 165, 18, 217, 186, 37, 18, 217, 162, 37, 47, 91, 202,
                153
            ]),
            Architecture::X64,
        ),
    ] {
        let a = analyze(code, mode, 0, 0);
        assert_eq!(a.opaque_predicates.len(), 1);
        assert!(!a.opaque_predicates[0].taken);
        assert_eq!(a.score, 0);
    }
}

#[test]
fn new_decoder_paths_remain_bounded_under_prefix_truncation_and_mutation() {
    let seed = vigor_scanner::masked_bytes!([
        19, 226, 89, 90, 90, 90, 90, 90, 90, 90, 23, 211, 155, 19, 217, 179, 91, 19, 217, 163, 88,
        47, 91, 202, 153
    ]);
    for step in 0usize..1024 {
        let mut code = seed.to_vec();
        let at = step % code.len();
        code[at] ^= (step / seed.len()) as u8;
        code.truncate(step % (seed.len() + 1));
        for mode in [Architecture::X86, Architecture::X64] {
            let a = analyze(&code, mode, u64::MAX - 4, u64::MAX - 4);
            assert!(a.analyzed_bytes <= code.len());
            assert!(
                a.instructions
                    .iter()
                    .all(|i| i.offset + u64::from(i.length) <= code.len() as u64)
            );
            assert!(a.api_hash_offsets.len() <= 128);
            assert!(a.opaque_predicates.len() <= 128);
        }
    }
}
