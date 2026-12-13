use super::*;
use crate::parsers::test_support as fixtures;
use fixtures::*;

#[test]
fn both_classes_and_byte_orders_parse_cleanly() {
    for wide in [false, true] {
        for big in [false, true] {
            let a = ElfAnalyzer::analyze(&elf(wide, big)).unwrap();
            assert_eq!(
                a.class,
                if wide {
                    ElfClass::Elf64
                } else {
                    ElfClass::Elf32
                }
            );
            assert_eq!(a.endian, if big { Endian::Big } else { Endian::Little });
            assert_eq!(a.sections[1].name, ".text");
            assert_eq!(a.segments[0].file_size, 512);
            assert_eq!(a.entry_point, 0x400200);
            assert_eq!(a.score, 0);
            assert!(a.stripped);
            assert_eq!(a.sections[1].entropy, 0.0);
        }
    }
}

#[test]
fn decodes_executable_elf_sections_and_extracts_call_edges() {
    let mut bytes = elf(true, false);
    let encoded = [15, 18, 211, 191, 178, 91, 90, 90, 90, 202, 153, 202, 153];
    for (index, byte) in encoded.iter().enumerate() {
        bytes[0x200 + index] = byte ^ 0x5a;
    }
    let analysis = ElfAnalyzer::analyze(&bytes).unwrap();
    assert_eq!(analysis.code_analysis.len(), 1);
    assert_eq!(analysis.code_analysis[0].function_prologues, [0x200]);
    assert!(
        analysis.code_analysis[0]
            .cfg_edges
            .iter()
            .any(|edge| edge.kind == crate::disasm::FlowKind::Call)
    );
}

#[test]
fn detects_wx_entropy_stack_entry_and_packer_indicators() {
    let mut b = elf(true, false);
    put32(&mut b, 68, 7, false);
    put64(&mut b, 0x448, 7, false);
    for i in 0..512 {
        b[0x200 + i] = i as u8;
    }
    b[0x701..0x706].copy_from_slice(crate::masked_bytes!([15, 10, 2, 106, 90]));
    put64(&mut b, 24, 0x900000, false);
    let a = ElfAnalyzer::analyze(&b).unwrap();
    for id in [
        "elf.segment.wx",
        "elf.section.rwx",
        "elf.section.high_entropy",
        "elf.packer.upx",
        "elf.entry.unmapped",
    ] {
        assert!(a.findings.iter().any(|f| f.rule_id == id), "{id}");
    }
    assert!(a.score <= 100);
    assert!(a.sections[1].entropy > 7.9);
    put32(&mut b, 64, 0x6474e551, false);
    assert!(
        ElfAnalyzer::analyze(&b)
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "elf.stack.executable")
    );
}

#[test]
fn nobits_and_stripped_binaries_are_not_packing_evidence() {
    let mut b = elf(true, false);
    put32(&mut b, 0x444, 8, false);
    put64(&mut b, 0x448, 3, false);
    put64(&mut b, 0x458, u64::MAX, false);
    put64(&mut b, 0x460, 1 << 24, false);
    let a = ElfAnalyzer::analyze(&b).unwrap();
    assert_eq!(a.score, 0);
    assert_eq!(a.sections[1].entropy, 0.0);
    put64(&mut b, 40, 0, false);
    put16(&mut b, 60, 0, false);
    put16(&mut b, 62, 0, false);
    assert_eq!(ElfAnalyzer::analyze(&b).unwrap().score, 0);
}

#[test]
fn extended_numbering_is_supported_and_bounded() {
    let mut b = elf(true, false);
    put16(&mut b, 56, 0xffff, false);
    put16(&mut b, 60, 0, false);
    put16(&mut b, 62, 0xffff, false);
    put64(&mut b, 0x420, 3, false);
    put32(&mut b, 0x428, 2, false);
    put32(&mut b, 0x42c, 1, false);
    assert_eq!(ElfAnalyzer::analyze(&b).unwrap().sections.len(), 3);
    put64(&mut b, 0x420, 4097, false);
    assert_eq!(
        ElfAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn rejects_bad_headers_tables_names_and_ranges_without_panics() {
    let original = elf(true, false);
    for n in 4..64 {
        assert!(ElfAnalyzer::analyze(&original[..n]).is_err());
    }
    assert_eq!(
        ElfAnalyzer::analyze(b"ordinary text").unwrap_err().kind,
        AnalysisErrorKind::NotFormat
    );
    for (offset, bytes) in [
        (4, vec![3]),
        (5, vec![0]),
        (6, vec![2]),
        (20, vec![0; 4]),
        (52, vec![1, 0]),
        (54, vec![1, 0]),
        (62, vec![3, 0]),
        (40, u64::MAX.to_le_bytes().to_vec()),
        (0x458, u64::MAX.to_le_bytes().to_vec()),
        (0x440, u32::MAX.to_le_bytes().to_vec()),
        (0x470, 3u64.to_le_bytes().to_vec()),
        (104, u64::MAX.to_le_bytes().to_vec()),
    ] {
        let mut b = original.clone();
        b[offset..offset + bytes.len()].copy_from_slice(&bytes);
        assert!(ElfAnalyzer::analyze(&b).is_err(), "offset {offset:x}");
    }
    let mut b = original;
    b[0x700..0x711].fill(b'x');
    assert!(ElfAnalyzer::analyze(&b).is_err());
}

#[test]
fn table_limits_and_cancellation_are_explicit() {
    let mut b = elf(false, false);
    put16(&mut b, 48, 4097, false);
    assert_eq!(
        ElfAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let e = ElfAnalyzer::analyze_reader_with(&mut Cursor::new(&b), b.len() as u64, &|| true)
        .unwrap_err();
    assert_eq!(e.kind, AnalysisErrorKind::Cancelled);
}

#[test]
fn deterministic_mutations_do_not_panic() {
    let b = elf(true, false);
    let mut state = 1977u64;
    for _ in 0..1024 {
        let mut data = b.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let i = (state >> 32) as usize % data.len();
            data[i] ^= state as u8;
        }
        let _ = ElfAnalyzer::analyze(&data);
    }
}
