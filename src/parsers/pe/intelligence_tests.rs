use super::tests::{fixture::*, has, parse};
use super::*;

// Independent fixture writer uses the documented Rich checksum algorithm.
fn with_rich(plus: bool) -> Vec<u8> {
    let mut b = minimal(plus);
    let start = 64;
    let id = 0x0102_0304u32;
    let count = 7u32;
    let mut checksum = start as u32;
    for (at, byte) in b[..start].iter().enumerate() {
        if !(60..64).contains(&at) {
            let shift = (at % 32) as u32;
            checksum = checksum.wrapping_add(u32::from(*byte).rotate_left(shift));
        }
    }
    checksum = checksum.wrapping_add(id.rotate_left(count));
    put32(&mut b, start, u32::from_le_bytes(*b"DanS") ^ checksum);
    for at in [68, 72, 76] {
        put32(&mut b, at, checksum);
    }
    put32(&mut b, 80, id ^ checksum);
    put32(&mut b, 84, count ^ checksum);
    b[88..92].copy_from_slice(b"Rich");
    put32(&mut b, 92, checksum);
    b
}

#[test]
fn rich_records_decode_in_both_formats_and_absence_is_clean() {
    for plus in [false, true] {
        assert!(parse(&minimal(plus)).rich_header.is_none());
        let a = parse(&with_rich(plus));
        assert_eq!(a.score, 0);
        let rich = a.rich_header.unwrap();
        assert!(rich.valid_structure && rich.checksum_valid);
        assert_eq!(
            rich.range,
            FileRange {
                offset: 64,
                size: 32
            }
        );
        assert_eq!(
            rich.entries,
            vec![RichEntry {
                product_id: 0x102,
                build: 0x304,
                count: 7
            }]
        );
    }
}

#[test]
fn rich_checksum_and_structural_anomalies_are_low_weight_and_explained() {
    for plus in [false, true] {
        let mut b = with_rich(plus);
        b[10] ^= 1; // Post-link DOS edit, with intact encoded records.
        let a = parse(&b);
        assert_eq!(a.score, 5);
        assert!(has(&a, "pe.rich_header.checksum"));
        assert_eq!(a.findings[0].offset, Some(64));
        let mut b = with_rich(plus);
        b[68] ^= 1;
        let a = parse(&b);
        assert_eq!(a.score, 5);
        assert!(has(&a, "pe.rich_header.malformed"));
        b[64..68].fill(0);
        assert!(has(&parse(&b), "pe.rich_header.malformed"));
    }
}

#[test]
fn section_ratios_need_executable_entropy_and_ignore_bss_and_padding() {
    for plus in [false, true] {
        let mut b = minimal(plus);
        b.resize(0x3400, 0);
        let at = section_table(plus);
        // 2 KiB of file-backed instructions, a 10 KiB virtual section.
        section(&mut b, at, ".text", 0x1000, 0x800, 0x2400, 0x6000_0020);
        put32(&mut b, at + 8, 0x2800);
        put32(&mut b, at + 40 + 12, 0x4000);
        put32(&mut b, OPTIONAL + 56, 0x7000);
        for (i, byte) in b[0x2400..0x2c00].iter_mut().enumerate() {
            *byte = i as u8;
        }
        let a = parse(&b);
        assert_eq!(a.sections[0].virtual_to_raw_ratio(), Some(5.0));
        assert!(has(&a, "pe.section.size_ratio"));
        assert!(!has(&a, "pe.section.virtual_expansion"));
        assert_eq!(
            a.findings
                .iter()
                .find(|f| f.rule_id == "pe.section.size_ratio")
                .unwrap()
                .offset,
            Some((at + 8) as u64)
        );
        for flags in [0x4000_0040, 0xc000_0080] {
            put32(&mut b, at + 36, flags);
            assert!(!has(&parse(&b), "pe.section.size_ratio"));
        }
        put32(&mut b, at + 36, 0x6000_0020);
        b[0x2400..0x2c00].fill(0x90);
        assert!(!has(&parse(&b), "pe.section.size_ratio"));
        put32(&mut b, at + 16, 0);
        assert_eq!(parse(&b).sections[0].virtual_to_raw_ratio(), None);
        // VirtualSize=0 means use SizeOfRawData; no excess-data penalty.
        let mut b = minimal(plus);
        put32(&mut b, at + 8, 0);
        assert_eq!(parse(&b).score, 0);
    }
}

#[test]
fn rich_stub_budget_is_explicit_and_malformed_record_mutations_never_panic() {
    let mut b = minimal(false);
    let old_headers = b[PE..0x200].to_vec();
    b.resize(0x11000, 0);
    b[0x10004..0x10004 + old_headers.len()].copy_from_slice(&old_headers);
    put32(&mut b, 60, 0x10004);
    put32(&mut b, 0x10004 + 24 + 60, 0x10400);
    put32(&mut b, 0x10004 + 24 + 56, 0x20000);
    let table = 0x10004 + 24 + 224;
    put32(&mut b, table + 20, 0x10400);
    put32(&mut b, table + 40 + 20, 0x10600);
    b.resize(0x12600, 0);
    assert_eq!(
        PeAnalyzer::analyze_at(&b, FIXED_TIME).unwrap_err().kind,
        PeErrorKind::LimitExceeded
    );
    let b = with_rich(false);
    for seed in 0..512usize {
        let mut mutated = b.clone();
        mutated[64 + seed % 32] ^= (seed / 32 + 1) as u8;
        let a = parse(&mutated);
        assert!(a.score <= 100);
    }
}
