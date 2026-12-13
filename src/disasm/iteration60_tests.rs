use super::*;

#[test]
fn iteration60_overflowing_code_ranges_stop_before_addresses_alias() {
    let bytes = vec![crate::masked_bytes!([162])[0]; 64];
    for architecture in [Architecture::X86, Architecture::X64] {
        for remaining in [0, 1, 7, 15, 63, 64] {
            for (file_offset, base) in [
                (0, u64::MAX - remaining),
                (u64::MAX - remaining, 0x1000),
                (u64::MAX - remaining, u64::MAX - remaining),
            ] {
                let result = analyze(&bytes, architecture, file_offset, base);
                let expected = bytes.len().min(remaining as usize + 1);
                assert_eq!(result.analyzed_bytes, expected);
                assert_eq!(result.truncated, expected < bytes.len());
                assert_eq!(result.instructions.len(), expected);
                for (offset, instruction) in result.instructions.iter().enumerate() {
                    assert_eq!(instruction.address, base + offset as u64);
                    assert_eq!(instruction.offset, offset as u64);
                    assert!(file_offset.checked_add(instruction.offset).is_some());
                }
                assert!(result.cfg_edges.is_empty());
                assert!(result.findings.is_empty());
                assert_eq!(result.score, 0);
            }
        }
    }
}

#[test]
fn iteration60_relative_transfers_wrap_the_next_address_before_displacement() {
    // A short branch at the last two representable addresses targets itself.
    let bytes = crate::masked_bytes!([177, 164]);
    for architecture in [Architecture::X86, Architecture::X64] {
        let result = analyze(bytes, architecture, 0, u64::MAX - 1);
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].length, 2);
        assert_eq!(result.instructions[0].branch_target, Some(u64::MAX - 1));
        assert_eq!(result.cfg_edges.len(), 1);
        assert_eq!(result.cfg_edges[0].source, u64::MAX - 1);
        assert_eq!(result.cfg_edges[0].target, u64::MAX - 1);
        assert!(!result.truncated);
        assert_eq!(result.score, 0);
    }
}
