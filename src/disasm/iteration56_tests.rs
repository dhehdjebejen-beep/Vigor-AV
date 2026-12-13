use super::*;

#[test]
fn iteration56_opcode_prefix_mutations_preserve_instruction_and_cfg_bounds() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for opcode in 0..=u8::MAX {
            for prefix in [
                b"".as_slice(),
                &[0x0f],
                &[0x0f, 0x38],
                &[0x66, 0x0f],
                &[0x67, 0x48],
            ] {
                let mut bytes = prefix.to_vec();
                bytes.push(opcode);
                bytes.extend((0..12).map(|index| opcode.wrapping_mul(31).wrapping_add(index)));
                for end in 0..=bytes.len() {
                    let base = if opcode % 2 == 0 {
                        0x4000
                    } else {
                        u64::MAX - 7
                    };
                    let result = analyze(&bytes[..end], architecture, u64::MAX - 7, base);
                    let analyzed = end.min(8);
                    assert_eq!(result.analyzed_bytes, analyzed);
                    assert_eq!(result.truncated, end > analyzed);
                    let mut next = 0;
                    for instruction in &result.instructions {
                        assert_eq!(instruction.offset, next);
                        assert!((1..=15).contains(&instruction.length));
                        next += u64::from(instruction.length);
                        assert!(next <= analyzed as u64);
                    }
                    assert_eq!(next, analyzed as u64);
                    assert!(
                        result.basic_blocks.iter().all(|block| {
                            block.start < block.end && block.end <= analyzed as u64
                        })
                    );
                    assert!(result.cfg_edges.iter().all(|edge| {
                        result
                            .instructions
                            .iter()
                            .any(|instruction| instruction.address == edge.source)
                    }));
                }
            }
        }
    }
}
