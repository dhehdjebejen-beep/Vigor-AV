//! Synthetic instruction encodings are decoded in memory and never executed.
use vigor_scanner::disasm::{self, Architecture, FlowKind, InstructionKind};

fn counter_code(width: usize, address_override: bool, value: u64, opcode: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    if width == 2 {
        bytes.push(0x66);
    }
    if width == 8 {
        bytes.push(0x48);
    }
    bytes.push(0xb9);
    bytes.extend_from_slice(&value.to_le_bytes()[..width]);
    if address_override {
        bytes.push(0x67);
    }
    bytes.extend([opcode, 1, 0xc3, 0xc3]);
    bytes
}

#[test]
fn xop_immediate_forms_never_decode_operand_bytes_as_control_flow() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in [
            0xa2, 0xa3, 0xc0, 0xc1, 0xc2, 0xc3, 0xcc, 0xcd, 0xce, 0xcf, 0xec, 0xed, 0xee, 0xef,
        ] {
            for immediate in 0..=255 {
                let mut bytes = vigor_scanner::masked::decode(&[213, 178, 34]);
                bytes.extend([opcode, 0xc0, immediate, 0xc3]);
                let result = disasm::analyze(&bytes, architecture, 0, 0x1000);
                assert_eq!(
                    result.instructions.len(),
                    2,
                    "{architecture:?} {opcode:x} {immediate:x}"
                );
                assert_eq!(result.instructions[0].length, 6);
                assert_eq!(result.instructions[1].kind, InstructionKind::Return);
                assert!(result.cfg_edges.is_empty());
                assert_eq!(result.score, 0);
            }
        }
    }
    // Register-source rotate forms on map 9 carry no immediate.
    let bytes = vigor_scanner::masked::decode(&[213, 179, 34, 202, 154, 153]);
    let result = disasm::analyze(&bytes, Architecture::X64, 0, 0);
    assert_eq!(result.instructions[0].length, 5);
    assert_eq!(result.instructions[1].kind, InstructionKind::Return);
}

#[test]
fn loop_and_counter_zero_proofs_obey_address_size_wrapping_and_x64_zero_extension() {
    for (architecture, override_address, write_width, counter_width) in [
        (Architecture::X86, false, 4, 4),
        (Architecture::X86, true, 2, 2),
        (Architecture::X64, false, 8, 8),
        (Architecture::X64, false, 4, 8),
        (Architecture::X64, true, 4, 4),
    ] {
        for opcode in [0xe2, 0xe3] {
            for value in [0, 1, 2, 0xffff, 0x1_0000, u32::MAX as u64, u64::MAX] {
                let bytes = counter_code(write_width, override_address, value, opcode);
                let result = disasm::analyze(&bytes, architecture, 0x200, 0x1400);
                let [proof] = result.opaque_predicates.as_slice() else {
                    panic!("{result:?}")
                };
                let written = value & (u64::MAX >> (64 - write_width * 8));
                let mask = u64::MAX >> (64 - counter_width * 8);
                let expected = if opcode == 0xe2 {
                    written.wrapping_sub(1) & mask != 0
                } else {
                    written & mask == 0
                };
                assert_eq!(proof.taken, expected);
                let original: Vec<_> = result
                    .cfg_edges
                    .iter()
                    .filter(|e| e.source == proof.branch_address)
                    .collect();
                let simplified: Vec<_> = result
                    .deobfuscated_cfg_edges
                    .iter()
                    .filter(|e| e.source == proof.branch_address)
                    .collect();
                assert_eq!(original.len(), 2);
                assert_eq!(simplified.len(), 1);
                assert_eq!(
                    simplified[0].kind,
                    if expected {
                        FlowKind::ConditionalJump
                    } else {
                        FlowKind::Fallthrough
                    }
                );
                assert_eq!(result.score, 0);
            }
        }
    }
}

#[test]
fn counter_proofs_reject_alternate_entries_unknown_flags_and_incompatible_writes() {
    let plain = counter_code(4, false, 0, 0xe3);
    let branch = 5;
    for architecture in [Architecture::X86, Architecture::X64] {
        for padding in 0..=8 {
            let mut bytes = plain.clone();
            bytes.splice(branch..branch, std::iter::repeat_n(0x90, padding));
            let result = disasm::analyze(&bytes, architecture, 0, 0);
            assert_eq!(result.opaque_predicates.len(), 1);
        }
        let mut too_much = plain.clone();
        too_much.splice(branch..branch, std::iter::repeat_n(0x90, 9));
        let mut changes_counter = plain.clone();
        changes_counter.splice(branch..branch, [0x59]); // POP counter: value is unknown.
        let mut alternate = vigor_scanner::masked::decode(&[177, 95]);
        alternate.extend_from_slice(&plain); // Direct entry bypasses the MOV.
        let mut padding_entry = vigor_scanner::masked::decode(&[177, 95]);
        padding_entry.extend_from_slice(&plain[..branch]);
        padding_entry.push(0x90);
        padding_entry.extend_from_slice(&plain[branch..]);
        for bytes in [
            too_much,
            changes_counter,
            alternate,
            padding_entry,
            counter_code(2, false, 0, 0xe3),
            counter_code(4, false, 0, 0xe0),
            counter_code(4, false, 0, 0xe1),
        ] {
            let result = disasm::analyze(&bytes, architecture, 0, 0);
            assert!(result.opaque_predicates.is_empty(), "{bytes:x?}");
            assert_eq!(result.cfg_edges, result.deobfuscated_cfg_edges);
        }
    }
}

#[test]
fn repeated_routine_counter_branches_stay_unscored_and_share_the_proof_cap() {
    let code = counter_code(4, false, 1, 0xe2).repeat(160);
    let result = disasm::analyze(&code, Architecture::X64, 0, 0);
    assert_eq!(result.opaque_predicates.len(), 128);
    assert!(result.findings.is_empty());
    assert_eq!(result.score, 0);
}

#[test]
fn variable_count_hash_rotations_require_a_correlated_backward_loop() {
    let looped = vigor_scanner::masked_bytes!([137, 146, 89, 154, 47, 160]);
    let result = disasm::analyze(looped, Architecture::X64, 41, 0x1000);
    assert_eq!(result.api_hash_offsets, [41]);
    assert!(
        result
            .findings
            .iter()
            .any(|finding| finding.rule_id == "disasm.api_hashing")
    );

    let no_loop = vigor_scanner::masked_bytes!([137, 146, 89, 154, 201]);
    assert!(
        disasm::analyze(no_loop, Architecture::X64, 41, 0x1000)
            .api_hash_offsets
            .is_empty()
    );
    let different_accumulator = vigor_scanner::masked_bytes!([137, 146, 89, 146, 47, 160]);
    assert!(
        disasm::analyze(different_accumulator, Architecture::X64, 41, 0x1000)
            .api_hash_offsets
            .is_empty()
    );
}

#[test]
fn expanded_encodings_survive_every_truncation_and_deterministic_mutations() {
    let mut code = vigor_scanner::masked::decode(&[213, 178, 34, 249, 154, 177]);
    code.extend(counter_code(8, false, u64::MAX, 0xe2));
    for architecture in [Architecture::X86, Architecture::X64] {
        for end in 0..=code.len() {
            let result = disasm::analyze(&code[..end], architecture, 0, 0);
            assert!(result.analyzed_bytes <= end);
        }
        let mut state = 0x12345678u32;
        for _ in 0..512 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let mut bytes = code.clone();
            let at = state as usize % bytes.len();
            bytes[at] ^= (state >> 8) as u8;
            let result = disasm::analyze(&bytes, architecture, 0, 0);
            assert!(result.analyzed_bytes <= bytes.len());
            assert!(result.instructions.iter().all(|i| i.length > 0
                && i.length <= 15
                && i.offset + u64::from(i.length) <= bytes.len() as u64));
        }
    }
}
