use super::*;
use crate::parsers::test_support as fixtures;
use fixtures::*;

#[test]
fn parses_thin_and_universal_images_in_all_layouts() {
    for wide in [false, true] {
        for big in [false, true] {
            let a = MachOAnalyzer::analyze(&macho(wide, big)).unwrap();
            assert!(!a.universal);
            assert_eq!(a.score, 0);
            assert_eq!(a.images[0].is_64, wide);
            assert_eq!(
                a.images[0].endian,
                if big { Endian::Big } else { Endian::Little }
            );
            assert_eq!(a.images[0].segments[0].sections[0].name, "__text");
            assert_eq!(a.images[0].entry_point, Some(0x200));
            let a = MachOAnalyzer::analyze(&fat(wide, big)).unwrap();
            assert!(a.universal);
            assert_eq!(a.images.len(), 2);
            assert_eq!(a.score, 0);
            assert_eq!(a.images[1].entry_point, Some(0x2200));
            assert_eq!(a.images[0].segments[0].sections[0].offset, 0x1200);
        }
    }
}

#[test]
fn reports_wx_high_entropy_packing_and_bad_entry() {
    let mut b = macho(true, false);
    put32(&mut b, 32 + 56, 7, false);
    put32(&mut b, 32 + 60, 7, false);
    for i in 0..512 {
        b[0x200 + i] = i as u8;
    }
    b[104..110].copy_from_slice(crate::masked_bytes!([5, 5, 15, 10, 2, 106]));
    put64(&mut b, 32 + 152 + 8, 0xffff, false);
    let a = MachOAnalyzer::analyze(&b).unwrap();
    for id in [
        "macho.segment.wx",
        "macho.section.high_entropy",
        "macho.packer.upx",
        "macho.entry.unmapped",
    ] {
        assert!(a.findings.iter().any(|f| f.rule_id == id), "{id}");
    }
    assert!(a.score > 0);
}

#[test]
fn zero_fill_is_not_read_or_scored_as_packing() {
    let mut b = macho(false, false);
    put32(&mut b, 84 + 56, 1, false);
    put32(&mut b, 84 + 40, u32::MAX, false);
    let a = MachOAnalyzer::analyze(&b).unwrap();
    assert_eq!(a.score, 0);
    assert!(a.images[0].segments[0].sections[0].zero_fill);
}

#[test]
fn rejects_invalid_load_commands_sections_and_slice_bounds() {
    let original = macho(true, false);
    for n in 4..32 {
        assert!(MachOAnalyzer::analyze(&original[..n]).is_err());
    }
    assert_eq!(
        MachOAnalyzer::analyze(b"hello").unwrap_err().kind,
        AnalysisErrorKind::NotFormat
    );
    for (p, v) in [
        (16, 3),
        (20, 4096),
        (36, 0),
        (36, 8),
        (36, 153),
        (96, 2),
        (104 + 48, u32::MAX),
    ] {
        let mut b = original.clone();
        put32(&mut b, p, v, false);
        assert!(MachOAnalyzer::analyze(&b).is_err(), "{p}");
    }
    let mut b = original;
    put64(&mut b, 104 + 40, u64::MAX, false);
    assert!(MachOAnalyzer::analyze(&b).is_err());
    let mut b = fat(false, true);
    put32(&mut b, 8 + 20 + 8, 0x1000, true);
    assert!(MachOAnalyzer::analyze(&b).is_err());
    let mut b = fat(true, true);
    put64(&mut b, 16, u64::MAX, true);
    assert!(MachOAnalyzer::analyze(&b).is_err());
    let mut b = fat(false, true);
    put32(&mut b, 8, 99, true);
    assert!(MachOAnalyzer::analyze(&b).is_err());
}

#[test]
fn commands_images_and_symbols_have_resource_limits() {
    let mut b = macho(true, false);
    put32(&mut b, 16, 4097, false);
    assert_eq!(
        MachOAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    let mut b = fat(false, false);
    put32(&mut b, 4, 17, false);
    assert_eq!(
        MachOAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
    assert_eq!(
        MachOAnalyzer::analyze_reader_with(&mut Cursor::new(b), 10, &|| true)
            .unwrap_err()
            .kind,
        AnalysisErrorKind::Cancelled
    );
}

#[test]
fn symbol_table_presence_controls_stripped_information() {
    let mut b = macho(true, false);
    let p = 32 + 152;
    put32(&mut b, p, 2, false);
    put32(&mut b, p + 4, 24, false);
    put32(&mut b, p + 8, 0x400, false);
    put32(&mut b, p + 12, 1, false);
    put32(&mut b, p + 16, 0x500, false);
    put32(&mut b, p + 20, 1, false);
    assert!(!MachOAnalyzer::analyze(&b).unwrap().images[0].stripped);
    put32(&mut b, p + 12, 65537, false);
    assert_eq!(
        MachOAnalyzer::analyze(&b).unwrap_err().kind,
        AnalysisErrorKind::LimitExceeded
    );
}

#[test]
fn deterministic_mutations_do_not_panic() {
    let b = macho(true, true);
    let mut state = 42u64;
    for _ in 0..1024 {
        let mut data = b.clone();
        for _ in 0..4 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let i = (state >> 32) as usize % data.len();
            data[i] ^= state as u8;
        }
        let _ = MachOAnalyzer::analyze(&data);
    }
}
