use vigor_scanner::disasm::{Architecture, FlowKind, analyze};

#[test]
fn byte_rotation_proofs_match_independent_width_and_count_boundary_vectors() {
    for value in 0u8..=255 {
        for count in [0u8, 1, 7, 8, 9, 31, 32, 63, 255] {
            let mut code = vigor_scanner::masked_bytes!([234]).to_vec();
            code.push(value);
            code.extend_from_slice(vigor_scanner::masked_bytes!([154, 154]));
            code.push(count);
            code.extend_from_slice(vigor_scanner::masked_bytes!([102]));
            code.push(value.rotate_left(u32::from(count & 31)));
            code.extend_from_slice(vigor_scanner::masked_bytes!([47, 91, 202, 153]));
            let a = analyze(&code, Architecture::X64, 0, 0);
            assert_eq!(a.opaque_predicates.len(), 1, "value {value}, count {count}");
            assert!(
                !a.opaque_predicates[0].taken,
                "value {value}, count {count}"
            );
            assert_eq!(a.score, 0);
        }
    }
}

#[test]
fn getpc_correlation_does_not_cross_a_return_into_a_separate_transform_function() {
    let mut code = vigor_scanner::masked_bytes!([178, 90, 90, 90, 90, 4, 153]).to_vec();
    code.extend_from_slice(vigor_scanner::masked_bytes!([
        218, 108, 121, 154, 92, 91, 177, 162, 153
    ]));
    let a = analyze(&code, Architecture::X64, 0, 0);
    assert!(!has(&a, "disasm.getpc_transform"));
    assert!(!a.decrypt_loop_offsets.is_empty());
}

fn has(a: &vigor_scanner::disasm::CodeAnalysis, id: &str) -> bool {
    a.findings.iter().any(|f| f.rule_id == id)
}

#[test]
fn folded_hash_constants_are_found_without_plaintext_seed_immediates() {
    let code = vigor_scanner::masked_bytes!([226, 34, 12, 110, 72, 111, 39, 25, 110, 72, 153]);
    for mode in [Architecture::X86, Architecture::X64] {
        let a = analyze(code, mode, 73, 0x4000);
        assert_eq!(a.api_hash_offsets, [78]);
        assert!(has(&a, "disasm.api_hashing"));
        assert_eq!(a.findings[0].offset, Some(78));
    }
}

#[test]
fn width_accurate_arithmetic_and_rotate_proofs_remove_only_infeasible_edges() {
    for (code, mode, branch) in [
        (
            vigor_scanner::masked_bytes!([
                234, 219, 154, 154, 91, 154, 146, 91, 94, 165, 102, 218, 47, 91, 202, 153
            ]),
            Architecture::X86,
            12,
        ),
        (
            vigor_scanner::masked_bytes!([
                234, 219, 154, 154, 91, 154, 146, 91, 94, 165, 102, 218, 47, 91, 202, 153
            ]),
            Architecture::X64,
            12,
        ),
        (
            vigor_scanner::masked_bytes!([
                27, 226, 91, 90, 90, 90, 27, 217, 154, 165, 27, 217, 162, 90, 47, 91, 202, 153
            ]),
            Architecture::X64,
            14,
        ),
    ] {
        let a = analyze(code, mode, 51, 0x4000);
        assert_eq!(a.opaque_predicates.len(), 1);
        assert!(!a.opaque_predicates[0].taken);
        assert!(
            a.cfg_edges
                .iter()
                .any(|e| e.source == 0x4000 + branch && e.kind == FlowKind::ConditionalJump)
        );
        assert!(
            !a.deobfuscated_cfg_edges
                .iter()
                .any(|e| e.source == 0x4000 + branch && e.kind == FlowKind::ConditionalJump)
        );
        assert_eq!(a.score, 0, "a single local arithmetic proof is benign");
    }
}

#[test]
fn arithmetic_proofs_stop_at_entries_unknown_writes_memory_and_width_changes() {
    for middle in [
        vigor_scanner::masked_bytes!([211, 138]),
        vigor_scanner::masked_bytes!([60, 217, 154, 91]),
        vigor_scanner::masked_bytes!([217, 90, 91]),
    ] {
        let mut code = vigor_scanner::masked_bytes!([226, 91, 90, 90, 90]).to_vec();
        code.extend_from_slice(middle);
        code.extend_from_slice(vigor_scanner::masked_bytes!([217, 154, 91]));
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            217, 162, 88, 47, 91, 202, 153
        ]));
        assert!(
            analyze(&code, Architecture::X64, 0, 0)
                .opaque_predicates
                .is_empty()
        );
    }
    let mut code = vigor_scanner::masked_bytes!([177, 95]).to_vec(); // targets ADD, bypassing the seed
    code.extend_from_slice(vigor_scanner::masked_bytes!([226, 91, 90, 90, 90]));
    code.extend_from_slice(vigor_scanner::masked_bytes!([217, 154, 91]));
    code.extend_from_slice(vigor_scanner::masked_bytes!([
        217, 162, 88, 47, 91, 202, 153
    ]));
    assert!(
        analyze(&code, Architecture::X64, 0, 0)
            .opaque_predicates
            .is_empty()
    );
    for count in [8, 9] {
        let mut code = vigor_scanner::masked_bytes!([226, 91, 90, 90, 90]).to_vec();
        for _ in 0..count {
            code.extend_from_slice(vigor_scanner::masked_bytes!([217, 154, 91]));
        }
        code.extend_from_slice(vigor_scanner::masked_bytes!([
            217, 162, 88, 47, 91, 202, 153
        ]));
        assert_eq!(
            analyze(&code, Architecture::X64, 0, 0)
                .opaque_predicates
                .len(),
            usize::from(count == 8)
        );
    }
}

#[test]
fn hash_search_checks_later_candidates_without_crossing_control_transfers() {
    assert!(
        analyze(
            vigor_scanner::masked_bytes!([155, 146, 87, 153, 217, 154, 91, 153]),
            Architecture::X64,
            0,
            0
        )
        .api_hash_offsets
        .is_empty()
    );
    assert_eq!(
        analyze(
            vigor_scanner::masked_bytes!([155, 146, 87, 153, 155, 146, 87, 217, 154, 91, 153]),
            Architecture::X64,
            20,
            0
        )
        .api_hash_offsets,
        [24]
    );
}

#[test]
fn position_discovery_requires_a_nearby_transform_loop_and_retains_real_offsets() {
    for mode in [Architecture::X86, Architecture::X64] {
        let a = analyze(
            vigor_scanner::masked_bytes!([
                178, 90, 90, 90, 90, 4, 218, 108, 121, 154, 92, 91, 177, 162, 153
            ]),
            mode,
            501,
            0x1000,
        );
        assert!(has(&a, "disasm.getpc_transform"));
        assert_eq!(
            a.findings
                .iter()
                .find(|f| f.rule_id == "disasm.getpc_transform")
                .unwrap()
                .offset,
            Some(501)
        );
        let benign = analyze(
            vigor_scanner::masked_bytes!([178, 90, 90, 90, 90, 4, 153]),
            mode,
            0,
            0,
        );
        assert_eq!(benign.score, 0);
        assert!(benign.findings.is_empty());
        let mut distant = vigor_scanner::masked_bytes!([178, 90, 90, 90, 90, 4, 153])[..6].to_vec();
        distant.extend(std::iter::repeat_n(0xc3, 129));
        distant.extend_from_slice(
            &vigor_scanner::masked_bytes!([
                178, 90, 90, 90, 90, 4, 218, 108, 121, 154, 92, 91, 177, 162, 153
            ])[6..],
        );
        assert!(!has(
            &analyze(&distant, mode, 0, 0),
            "disasm.getpc_transform"
        ));
    }
}

#[test]
fn folded_feature_locations_are_capped_and_truncated_code_never_overreads() {
    let code = vigor_scanner::masked_bytes!([226, 34, 12, 110, 72, 111, 39, 25, 110, 72, 153]);
    let mut repeated = Vec::new();
    for _ in 0..160 {
        repeated.extend_from_slice(code);
    }
    let a = analyze(&repeated, Architecture::X64, 0, 0);
    assert_eq!(a.api_hash_offsets.len(), 128);
    for bytes in [
        vigor_scanner::masked_bytes!([
            234, 219, 154, 154, 91, 154, 146, 91, 94, 165, 102, 218, 47, 91, 202, 153
        ]),
        vigor_scanner::masked_bytes!([
            178, 90, 90, 90, 90, 4, 218, 108, 121, 154, 92, 91, 177, 162, 153
        ]),
        vigor_scanner::masked_bytes!([
            27, 226, 91, 90, 90, 90, 27, 217, 154, 165, 27, 217, 162, 90, 47, 91, 202, 153
        ]),
    ] {
        for end in 0..bytes.len() {
            for mode in [Architecture::X86, Architecture::X64] {
                let a = analyze(&bytes[..end], mode, u64::MAX - 4, u64::MAX - 4);
                assert!(a.analyzed_bytes <= end);
                assert!(
                    a.instructions
                        .iter()
                        .all(|i| i.offset + u64::from(i.length) <= end as u64)
                );
            }
        }
    }
}
