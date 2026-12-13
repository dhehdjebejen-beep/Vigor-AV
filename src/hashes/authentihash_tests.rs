use super::*;
// The parser's private test module also uses this shared inert fixture. Keep
// the fixture source shared without changing that module's visibility.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../tests/support/pe.rs"]
mod pe;

fn reference(bytes: &[u8], plus: bool, end: usize, directory: bool) -> String {
    // Explicit excluded spans, independent of the PE layout parser.
    let checksum = pe::OPTIONAL + 64;
    let security = pe::directories(plus) + 32;
    let mut digest = Sha256::new();
    for (at, &byte) in bytes[..end].iter().enumerate() {
        if !((checksum..checksum + 4).contains(&at)
            || directory && (security..security + 8).contains(&at))
        {
            digest.update(&[byte]);
        }
    }
    hex(&digest.finalize())
}

fn certificate(bytes: &mut Vec<u8>, plus: bool, size: usize) {
    let at = bytes.len();
    bytes.resize(at + size, 0xa5);
    pe::directory(bytes, plus, 4, at as u32, size as u32);
}

#[test]
fn sprint88_compact_section_ranges_preserve_maximum_reordering_and_reject_wrapping_ends() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        let headers = 0x1200;
        bytes.resize(headers + MAX_SECTIONS * 0x200, 0);
        pe::put16(&mut bytes, pe::PE + 6, MAX_SECTIONS as u16);
        pe::put32(&mut bytes, pe::OPTIONAL + 60, headers as u32);
        let table = pe::section_table(plus);
        bytes[table..headers].fill(0);
        for index in 0..MAX_SECTIONS {
            // Multiplication by 37 permutes all 96 raw-section positions.
            let raw = headers + (index * 37 % MAX_SECTIONS) * 0x200;
            pe::section(
                &mut bytes,
                table + index * 40,
                ".data",
                0x1000,
                0x200,
                raw as u32,
                0x4000_0040,
            );
        }
        certificate(&mut bytes, plus, 24);
        let expected = reference(&bytes, plus, bytes.len() - 24, true);
        assert_eq!(authentihash(&bytes), Ok(expected.clone()));
        assert_eq!(
            authentihash_reader_with_buffer(
                &mut Cursor::new(&bytes),
                bytes.len() as u64,
                &mut [0; 127]
            ),
            Ok(expected)
        );
        for (start, size) in [(u32::MAX, 1), (u32::MAX - 511, 512), (0x1200, u32::MAX)] {
            pe::put32(&mut bytes, table + 20, start);
            pe::put32(&mut bytes, table + 16, size);
            assert_eq!(
                authentihash_bytes(&bytes),
                Err(AuthentihashError::Malformed)
            );
            assert_eq!(
                authentihash_reader_bytes_with_buffer(
                    &mut Cursor::new(&bytes),
                    bytes.len() as u64,
                    &mut [0; 127]
                ),
                Err(AuthentihashError::Malformed)
            );
        }
    }
}

#[test]
fn contiguous_and_reordered_sections_with_bss_share_strict_layout_validation() {
    for plus in [false, true] {
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            for bss in 0..4 {
                let mut bytes = pe::minimal(plus);
                let headers = 0x400;
                bytes.resize(headers + 3 * 0x200, 0);
                pe::put16(&mut bytes, pe::PE + 6, 4);
                pe::put32(&mut bytes, pe::OPTIONAL + 60, headers as u32);
                let table = pe::section_table(plus);
                bytes[table..headers].fill(0);
                let mut nonempty = 0;
                for index in 0..4 {
                    let (size, start) = if index == bss {
                        (0, u32::MAX)
                    } else {
                        let start = headers + order[nonempty] * 0x200;
                        nonempty += 1;
                        (0x200, start as u32)
                    };
                    pe::section(
                        &mut bytes,
                        table + index * 40,
                        ".data",
                        0x1000,
                        size,
                        start,
                        0x4000_0040,
                    );
                }
                let expected = reference(&bytes, plus, bytes.len(), true);
                assert_eq!(authentihash(&bytes), Ok(expected.clone()));
                assert_eq!(
                    authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64),
                    Ok(expected)
                );
                // Gap and overlap remain unsupported in either descriptor order.
                let first = if bss == 0 { 1 } else { 0 };
                let pointer = table + first * 40 + 20;
                let original = u32_at(&bytes, pointer);
                for shifted in [original - 1, original + 1] {
                    pe::put32(&mut bytes, pointer, shifted);
                    assert!(authentihash(&bytes).is_err(), "{plus}/{order:?}/{bss}");
                }
            }
        }
    }
}

#[test]
fn both_pe_formats_exclude_only_checksum_directory_and_certificate() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        // Nonzero overlay is covered, too; certificate contents remain inert.
        bytes.extend((0..128).map(|i| i as u8));
        let end = bytes.len();
        let original = authentihash(&bytes).unwrap();
        assert_eq!(original, reference(&bytes, plus, end, true));
        pe::put32(&mut bytes, pe::OPTIONAL + 64, 0x12345678);
        assert_eq!(authentihash(&bytes).unwrap(), original);
        certificate(&mut bytes, plus, 24);
        assert_eq!(authentihash(&bytes).unwrap(), original);
        bytes[end..].fill(0x5a);
        assert_eq!(authentihash(&bytes).unwrap(), original);
        for at in [0x42, pe::OPTIONAL + 16, 0x210, 0x410, end - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert_ne!(authentihash(&changed).unwrap(), original, "{plus}, {at:x}");
        }
    }
}

#[test]
fn absent_security_directory_is_hashed_as_ordinary_optional_header_bytes() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        pe::put32(&mut bytes, pe::directories(plus) - 4, 0);
        assert_eq!(
            authentihash(&bytes).unwrap(),
            reference(&bytes, plus, bytes.len(), false)
        );
        let first = authentihash(&bytes).unwrap();
        bytes[pe::directories(plus) + 32] = 1;
        assert_ne!(authentihash(&bytes).unwrap(), first);
    }
}

#[test]
fn section_table_order_does_not_change_coverage_and_bss_is_permitted() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        let table = pe::section_table(plus);
        bytes[table..table + 80].rotate_left(40);
        assert_eq!(
            authentihash(&bytes).unwrap(),
            reference(&bytes, plus, bytes.len(), true)
        );
        pe::put32(&mut bytes, table + 16, 0);
        assert_eq!(
            authentihash(&bytes).unwrap(),
            reference(&bytes, plus, bytes.len(), true)
        );
    }
}

#[test]
fn malformed_and_ambiguous_layouts_fail_instead_of_asserting_a_fingerprint() {
    for plus in [false, true] {
        let base = pe::minimal(plus);
        for (at, value) in [
            (60, u32::MAX),
            (pe::OPTIONAL + 60, u32::MAX),
            (pe::OPTIONAL + 60, 8),
            (pe::directories(plus) - 4, u32::MAX),
            (pe::section_table(plus) + 16, u32::MAX),
            (pe::directories(plus) + 32, 0x2400),
        ] {
            let mut bytes = base.clone();
            pe::put32(&mut bytes, at, value);
            assert!(authentihash(&bytes).is_err(), "{plus}, {at:x}");
        }
        for raw in [0x100, 0x210, 0x410] {
            let mut bytes = base.clone();
            pe::put32(&mut bytes, pe::section_table(plus) + 20, raw);
            assert_eq!(
                authentihash(&bytes),
                Err(AuthentihashError::UnsupportedLayout)
            );
        }
        let mut bytes = base.clone();
        certificate(&mut bytes, plus, 16);
        bytes.extend_from_slice(&[0; 8]);
        assert_eq!(
            authentihash(&bytes),
            Err(AuthentihashError::UnsupportedLayout)
        );
        for size in 0..base.len() {
            assert!(authentihash(&base[..size]).is_err(), "truncated at {size}");
        }
    }
    assert_eq!(
        authentihash(b"ordinary text"),
        Err(AuthentihashError::NotPe)
    );
    assert_eq!(
        authentihash_reader(&mut Cursor::new([]), MAX_FILE + 1),
        Err(AuthentihashError::LimitExceeded)
    );
}

struct ShortReads<'a> {
    input: Cursor<&'a [u8]>,
    largest: usize,
    total: usize,
}
impl Read for ShortReads<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.largest = self.largest.max(bytes.len());
        let count = bytes.len().min(7);
        let read = self.input.read(&mut bytes[..count])?;
        self.total += read;
        Ok(read)
    }
}
impl Seek for ShortReads<'_> {
    fn seek(&mut self, at: SeekFrom) -> io::Result<u64> {
        self.input.seek(at)
    }
}

#[test]
fn reader_handles_short_reads_and_io_errors_with_bounded_storage() {
    let mut bytes = pe::minimal(true);
    bytes.resize(256 * 1024, 0x65);
    let mut reader = ShortReads {
        input: Cursor::new(&bytes),
        largest: 0,
        total: 0,
    };
    assert_eq!(
        authentihash_reader(&mut reader, bytes.len() as u64),
        authentihash(&bytes)
    );
    assert!(reader.largest <= 64 * 1024);
    assert!(reader.total < bytes.len() + 512);
    assert!(matches!(
        authentihash_reader(&mut Cursor::new(&bytes[..100]), bytes.len() as u64),
        Err(AuthentihashError::Io(io::ErrorKind::UnexpectedEof))
    ));
}

#[test]
fn reusable_read_buffers_preserve_exclusions_short_reads_and_error_outcomes() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        certificate(&mut bytes, plus, 24);
        let expected = authentihash(&bytes).unwrap();
        for width in [1, 3, 7, 63, 64, 127, 255, 4096, 64 * 1024, 128 * 1024] {
            let mut storage = vec![0xa5; width + 7];
            let mut reader = ShortReads {
                input: Cursor::new(&bytes),
                largest: 0,
                total: 0,
            };
            reader.input.set_position(37);
            assert_eq!(
                authentihash_reader_with_buffer(
                    &mut reader,
                    bytes.len() as u64,
                    &mut storage[..width]
                ),
                Ok(expected.clone()),
                "{plus}/{width}"
            );
            assert!(reader.largest <= 64 * 1024);
            assert!(storage[width..].iter().all(|&byte| byte == 0xa5));
            // Reusing dirty storage must not leak prior bytes into a digest.
            assert_eq!(
                authentihash_reader_with_buffer(
                    &mut Cursor::new(&bytes),
                    bytes.len() as u64,
                    &mut storage[..width]
                ),
                Ok(expected.clone())
            );
        }
        let mut reader = Cursor::new(&bytes);
        reader.set_position(37);
        assert_eq!(
            authentihash_reader_with_buffer(&mut reader, bytes.len() as u64, &mut []),
            Err(AuthentihashError::EmptyBuffer)
        );
        assert_eq!(reader.position(), 37);
        assert_eq!(
            authentihash_reader_with_buffer(
                &mut Cursor::new(&bytes[..100]),
                bytes.len() as u64,
                &mut [0; 3]
            ),
            Err(AuthentihashError::Io(io::ErrorKind::UnexpectedEof))
        );
        assert_eq!(
            authentihash_reader_with_buffer(&mut Cursor::new(&bytes), MAX_FILE + 1, &mut [0; 1]),
            Err(AuthentihashError::LimitExceeded)
        );
    }
}

#[test]
fn maximum_section_table_uses_one_bounded_read_and_constant_seek_count() {
    struct Counted<'a> {
        input: Cursor<&'a [u8]>,
        reads: usize,
        seeks: usize,
        largest: usize,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.largest = self.largest.max(bytes.len());
            self.input.read(bytes)
        }
    }
    impl Seek for Counted<'_> {
        fn seek(&mut self, at: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            self.input.seek(at)
        }
    }
    for plus in [false, true] {
        for count in [1, 2, MAX_SECTIONS] {
            let mut bytes = pe::minimal(plus);
            let headers = 0x1200;
            bytes.resize(headers + count * 0x200, 0);
            pe::put16(&mut bytes, pe::PE + 6, count as u16);
            pe::put32(&mut bytes, pe::OPTIONAL + 60, headers as u32);
            let table = pe::section_table(plus);
            bytes[table..headers].fill(0);
            for index in 0..count {
                pe::section(
                    &mut bytes,
                    table + index * 40,
                    ".data",
                    0x1000,
                    0x200,
                    (headers + index * 0x200) as u32,
                    0x4000_0040,
                );
            }
            let expected = reference(&bytes, plus, bytes.len(), true);
            let mut reader = Counted {
                input: Cursor::new(bytes.as_slice()),
                reads: 0,
                seeks: 0,
                largest: 0,
            };
            assert_eq!(
                authentihash_reader(&mut reader, bytes.len() as u64),
                Ok(expected.clone())
            );
            assert_eq!(authentihash(&bytes), Ok(expected));
            assert_eq!(reader.seeks, 3, "{plus}, {count}");
            assert_eq!(reader.reads, 4, "{plus}, {count}");
            assert!(reader.largest <= 64 * 1024);
            // BSS descriptors have no file bytes and must not create gaps.
            pe::put32(&mut bytes, table + (count - 1) * 40 + 16, 0);
            assert_eq!(
                authentihash(&bytes).unwrap(),
                reference(&bytes, plus, bytes.len(), true)
            );
        }
    }
}

#[test]
fn contiguous_short_headers_need_only_the_initial_and_hashing_seeks() {
    struct Counted<'a> {
        input: Cursor<&'a [u8]>,
        seeks: Vec<u64>,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.input.read(bytes)
        }
    }
    impl Seek for Counted<'_> {
        fn seek(&mut self, at: SeekFrom) -> io::Result<u64> {
            let position = self.input.seek(at)?;
            self.seeks.push(position);
            Ok(position)
        }
    }
    for plus in [false, true] {
        let base = pe::minimal(plus);
        let optional_size = if plus { 112 } else { 96 };
        let optional = 64 + 24;
        let table = optional + optional_size;
        let mut bytes = base.clone();
        bytes[64..optional + optional_size]
            .copy_from_slice(&base[pe::PE..pe::OPTIONAL + optional_size]);
        bytes[table..table + 80]
            .copy_from_slice(&base[pe::section_table(plus)..pe::section_table(plus) + 80]);
        pe::put32(&mut bytes, 60, 64);
        pe::put16(&mut bytes, 64 + 20, optional_size as u16);
        pe::put32(&mut bytes, optional + optional_size - 4, 0);
        let expected = authentihash(&bytes).unwrap();
        let mut reader = Counted {
            input: Cursor::new(bytes.as_slice()),
            seeks: Vec::new(),
        };
        reader.input.set_position(37);
        assert_eq!(
            authentihash_reader(&mut reader, bytes.len() as u64),
            Ok(expected)
        );
        assert_eq!(reader.seeks, [0, 0]);
    }
}

#[test]
fn failed_header_reads_and_seeks_invalidate_the_cached_position() {
    struct Unreliable {
        input: Cursor<[u8; 16]>,
        fail_read: bool,
        fail_seek: bool,
        seeks: usize,
    }
    impl Read for Unreliable {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.fail_read) {
                self.input.set_position(15);
                return Err(io::ErrorKind::Other.into());
            }
            self.input.read(bytes)
        }
    }
    impl Seek for Unreliable {
        fn seek(&mut self, at: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            if std::mem::take(&mut self.fail_seek) {
                self.input.set_position(15);
                return Err(io::ErrorKind::Other.into());
            }
            self.input.seek(at)
        }
    }
    for fail_seek in [false, true] {
        let mut inner = Unreliable {
            input: Cursor::new(std::array::from_fn(|i| i as u8)),
            fail_read: false,
            fail_seek: false,
            seeks: 0,
        };
        let mut reader = LayoutReader {
            inner: &mut inner,
            length: 16,
            position: None,
        };
        assert_eq!(reader.read_at::<4>(0), Ok([0, 1, 2, 3]));
        reader.inner.fail_read = !fail_seek;
        reader.inner.fail_seek = fail_seek;
        assert_eq!(
            reader.read_at::<4>(if fail_seek { 8 } else { 4 }),
            Err(AuthentihashError::Io(io::ErrorKind::Other))
        );
        assert_eq!(reader.position, None);
        assert_eq!(reader.read_at::<4>(4), Ok([4, 5, 6, 7]));
        assert_eq!(reader.inner.seeks, if fail_seek { 3 } else { 2 });
    }
}

#[test]
fn sequential_reader_excludes_fields_across_buffer_boundaries_and_never_reads_certificates() {
    struct ImageOnly<'a> {
        input: Cursor<&'a [u8]>,
        end: u64,
        seeks: usize,
    }
    impl Read for ImageOnly<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            assert!(
                self.input.position() + bytes.len() as u64 <= self.end,
                "certificate read"
            );
            self.input.read(bytes)
        }
    }
    impl Seek for ImageOnly<'_> {
        fn seek(&mut self, at: SeekFrom) -> io::Result<u64> {
            self.seeks += 1;
            self.input.seek(at)
        }
    }
    for plus in [false, true] {
        let base = pe::minimal(plus);
        for field in [64, if plus { 144 } else { 128 }] {
            for delta in [-8, -3, -1, 0, 1, 4] {
                let pe_at = (65536i64 - 24 - field + delta) as usize;
                let optional = pe_at + 24;
                let table = optional + if plus { 240 } else { 224 };
                let headers = (table + 80 + 511) & !511;
                let end = headers + 0x2200 + 128;
                let mut bytes = vec![0; end];
                bytes[..64].copy_from_slice(&base[..64]);
                bytes[pe_at..table + 80]
                    .copy_from_slice(&base[pe::PE..pe::section_table(plus) + 80]);
                pe::put32(&mut bytes, 60, pe_at as u32);
                pe::put32(&mut bytes, optional + 60, headers as u32);
                pe::put32(&mut bytes, table + 20, headers as u32);
                pe::put32(&mut bytes, table + 40 + 20, (headers + 0x200) as u32);
                for (index, byte) in bytes[headers..].iter_mut().enumerate() {
                    *byte = (index * 37 + index / 17) as u8;
                }
                bytes.resize(end + 24, 0xa5);
                let checksum = optional + 64;
                let security = optional + if plus { 144 } else { 128 };
                pe::put32(&mut bytes, security, end as u32);
                pe::put32(&mut bytes, security + 4, 24);
                let mut reference = Sha256::new();
                for (at, &byte) in bytes[..end].iter().enumerate() {
                    if !(checksum..checksum + 4).contains(&at)
                        && !(security..security + 8).contains(&at)
                    {
                        reference.update(&[byte]);
                    }
                }
                let expected = hex(&reference.finalize());
                let mut reader = ImageOnly {
                    input: Cursor::new(&bytes),
                    end: end as u64,
                    seeks: 0,
                };
                assert_eq!(
                    authentihash_reader(&mut reader, bytes.len() as u64),
                    Ok(expected.clone()),
                    "{plus}/{field}/{delta}"
                );
                assert_eq!(reader.seeks, 3);
                assert_eq!(authentihash(&bytes), Ok(expected));
            }
        }
    }
}

#[test]
fn optional_header_prefix_is_bounded_by_declared_directories_and_supports_large_padding() {
    for plus in [false, true] {
        let base = if plus { 112 } else { 96 };
        for count in 0..=5 {
            let mut bytes = pe::minimal(plus);
            let old = pe::section_table(plus);
            let sections = bytes[old..old + 80].to_vec();
            let size = base + count * 8;
            pe::put16(&mut bytes, pe::PE + 20, size as u16);
            pe::put32(&mut bytes, pe::OPTIONAL + base - 4, count as u32);
            let table = pe::OPTIONAL + size;
            bytes[table..table + 80].copy_from_slice(&sections);
            let expected = reference(&bytes, plus, bytes.len(), count > 4);
            assert_eq!(authentihash(&bytes), Ok(expected.clone()), "{plus}/{count}");
            assert_eq!(
                authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64),
                Ok(expected),
                "{plus}/{count}"
            );
        }
        // Optional-header padding is permitted, but it must stay in the digest.
        let original = pe::minimal(plus);
        let size = usize::from(u16::MAX);
        let table = pe::OPTIONAL + size;
        let headers = (table + 80 + 511) & !511;
        let mut bytes = vec![0; headers + 0x2200];
        let old = pe::section_table(plus);
        bytes[..old].copy_from_slice(&original[..old]);
        bytes[table..table + 80].copy_from_slice(&original[old..old + 80]);
        pe::put16(&mut bytes, pe::PE + 20, u16::MAX);
        pe::put32(&mut bytes, pe::OPTIONAL + 60, headers as u32);
        pe::put32(&mut bytes, table + 20, headers as u32);
        pe::put32(&mut bytes, table + 60, (headers + 0x200) as u32);
        let before = authentihash(&bytes).unwrap();
        assert_eq!(before, reference(&bytes, plus, bytes.len(), true));
        bytes[table - 1] = 1;
        let after = authentihash(&bytes).unwrap();
        assert_ne!(before, after);
        assert_eq!(
            authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64),
            Ok(after)
        );
    }
}

#[test]
fn slice_and_reader_paths_agree_for_every_prefix_and_mutated_header() {
    for plus in [false, true] {
        let mut bytes = pe::minimal(plus);
        certificate(&mut bytes, plus, 16);
        for end in 0..=bytes.len() {
            assert_eq!(
                authentihash(&bytes[..end]),
                authentihash_reader(&mut Cursor::new(&bytes[..end]), end as u64),
                "{plus}, {end}"
            );
        }
        for at in 0..pe::section_table(plus) + 80 {
            bytes[at] ^= 0x5a;
            assert_eq!(
                authentihash(&bytes),
                authentihash_reader(&mut Cursor::new(&bytes), bytes.len() as u64),
                "{plus}, {at}"
            );
            bytes[at] ^= 0x5a;
        }
    }
}

#[test]
fn raw_image_digests_match_the_independent_oracle_and_keep_errors_atomic() {
    for plus in [false, true] {
        for signed in [false, true] {
            for directories in [0, 4, 5, 16] {
                let mut bytes = pe::minimal(plus);
                pe::put32(&mut bytes, pe::directories(plus) - 4, directories);
                if signed && directories > 4 {
                    certificate(&mut bytes, plus, 16);
                }
                let content_end = bytes.len() - usize::from(signed && directories > 4) * 16;
                let expected = reference(&bytes, plus, content_end, directories > 4);
                let raw = authentihash_bytes(&bytes).unwrap();
                assert_eq!(hex(&raw), expected);
                let original = bytes.clone();
                let mut storage = [0xa5; 1025];
                for width in [1, 3, 63, 64, 127, 1024] {
                    let mut reader = Cursor::new(&bytes);
                    reader.set_position(17);
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut reader,
                            bytes.len() as u64,
                            &mut storage[..width]
                        ),
                        Ok(raw),
                        "{plus}/{signed}/{directories}/{width}"
                    );
                    assert!(storage[width..].iter().all(|&byte| byte == 0xa5));
                    storage.fill(0xa5);
                }
                assert_eq!(bytes, original);
                // A raw digest is never returned for truncated or ambiguous
                // inputs; all APIs retain the same validation failure.
                for end in [0, 63, 64, pe::PE + 23, pe::OPTIONAL + 67, bytes.len() - 17] {
                    let input = &bytes[..end];
                    assert_eq!(
                        authentihash_bytes(input).map(|d| hex(&d)),
                        authentihash(input)
                    );
                    assert_eq!(
                        authentihash_reader_bytes_with_buffer(
                            &mut Cursor::new(input),
                            end as u64,
                            &mut storage
                        )
                        .map(|d| hex(&d)),
                        authentihash(input)
                    );
                }
                assert_eq!(
                    authentihash_reader_bytes_with_buffer(
                        &mut Cursor::new(&bytes[..100]),
                        bytes.len() as u64,
                        &mut storage
                    ),
                    Err(AuthentihashError::Io(io::ErrorKind::UnexpectedEof))
                );
                assert_eq!(
                    authentihash_reader_bytes_with_buffer(
                        &mut Cursor::new(&bytes),
                        bytes.len() as u64,
                        &mut []
                    ),
                    Err(AuthentihashError::EmptyBuffer)
                );
            }
        }
    }
}

#[test]
fn sprint60_profile_authentihash() {
    use std::{hint::black_box, time::Instant};
    let mut bytes = pe::minimal(true);
    bytes.resize(256 * 1024, 0x65);
    let iterations = if cfg!(debug_assertions) { 1 } else { 32 };
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(authentihash(black_box(&bytes)).unwrap());
    }
    eprintln!(
        "authentihash SHA-256: {:.2} MiB/s",
        iterations as f64 * 0.25 / start.elapsed().as_secs_f64()
    );
}
