//! Ordered PE import fingerprinting with constant working storage.
use super::{hex, md5::Md5};
use crate::parsers::pe::{ImportModule, ImportName};

/// Batch short normalized fragments before compression. Storage is fixed even
/// for callers supplying names larger than the parser's ordinary name limits.
struct ImportDigest {
    digest: Md5,
    buffer: [u8; 1024],
    used: usize,
}

impl ImportDigest {
    fn new() -> Self {
        Self {
            digest: Md5::new(),
            buffer: [0; 1024],
            used: 0,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        self.append(bytes, false);
    }

    fn update_ascii_lowercase(&mut self, bytes: &[u8]) {
        self.append(bytes, true);
    }

    fn import(&mut self, prefix: &[u8], name: &[u8], lowercase: bool) {
        if let Some(length) = prefix
            .len()
            .checked_add(name.len())
            .filter(|&length| length <= self.buffer.len() - self.used)
        {
            // Ordinary imports fit together: reserve once and keep the two
            // copies independent of MD5's 64-byte compression boundaries.
            let target = &mut self.buffer[self.used..self.used + length];
            let (module, symbol) = target.split_at_mut(prefix.len());
            module.copy_from_slice(prefix);
            if lowercase {
                copy_lowercase(name, symbol);
            } else {
                symbol.copy_from_slice(name);
            }
            self.used += length;
        } else {
            // Fill the remaining batch before flushing. Feeding complete
            // 1024-byte batches keeps MD5's 64-byte blocks aligned instead of
            // copying a partial block on every ordinary batch overflow.
            self.update(prefix);
            self.append(name, lowercase);
        }
    }

    fn append(&mut self, mut bytes: &[u8], lowercase: bool) {
        while !bytes.is_empty() {
            if self.used == 0 && bytes.len() >= self.buffer.len() {
                if lowercase {
                    self.digest.update_ascii_lowercase(bytes);
                } else {
                    self.digest.update(bytes);
                }
                return;
            }
            let count = (self.buffer.len() - self.used).min(bytes.len());
            let target = &mut self.buffer[self.used..self.used + count];
            if lowercase {
                copy_lowercase(&bytes[..count], target);
            } else {
                target.copy_from_slice(&bytes[..count]);
            }
            self.used += count;
            bytes = &bytes[count..];
            if self.used == self.buffer.len() {
                self.digest.update(&self.buffer);
                self.used = 0;
            }
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        self.digest.update(&self.buffer[..self.used]);
        self.digest.finalize()
    }
}

#[inline]
fn copy_lowercase(source: &[u8], destination: &mut [u8]) {
    // Normalize during the copy instead of making a second pass over each
    // symbol. Non-ASCII bytes retain the legacy imphash normalization exactly.
    for (output, &byte) in destination.iter_mut().zip(source) {
        *output = byte.to_ascii_lowercase();
    }
}

/// MD5 of comma-separated, ASCII-lowercase `module.function` names, in IAT order.
/// DLL/OCX/SYS suffixes are removed; ordinals use `ordN` without a platform
/// ordinal database. This matches `parsers::pe::calculate_imphash` and does not
/// allocate normalized names, per-symbol strings, or a joined import list.
/// An import fingerprint is candidate evidence, never a signature trust check.
pub fn imphash(imports: &[ImportModule]) -> Option<String> {
    imphash_bytes(imports).map(|digest| hex(&digest))
}

/// The same ordered import fingerprint as [`imphash`], without allocating its
/// hexadecimal representation. Suitable for repeated candidate comparisons;
/// MD5 equality alone establishes neither file identity nor publisher trust.
pub fn imphash_bytes(imports: &[ImportModule]) -> Option<[u8; 16]> {
    // Import-free images and empty descriptor prefixes need no hashing scratch
    // or normalization. Start at the first actual thunk, preserving IAT order.
    let first_module = imports
        .iter()
        .position(|module| !module.symbols.is_empty())?;
    let imports = &imports[first_module..];
    let mut digest = ImportDigest::new();
    // Reuse scratch across descriptors. Real images have many small modules;
    // initializing these bounded buffers for every descriptor adds work that
    // does not contribute to the digest.
    let mut normalized = [0; 256];
    let mut digits = [0; 8];
    let mut first = true;
    for module in imports {
        if module.symbols.is_empty() {
            continue;
        }
        let name = &module.name;
        let stripped = name.len().checked_sub(4).filter(|&at| {
            name.get(at..).is_some_and(|suffix| {
                [".dll", ".ocx", ".sys"]
                    .iter()
                    .any(|expected| suffix.eq_ignore_ascii_case(expected))
            })
        });
        let name = stripped.map_or(name.as_str(), |end| &name[..end]);
        // Most DLL names fit here. Normalize the repeated module prefix once,
        // including both delimiters, instead of lowercasing it for every thunk.
        // Arbitrarily long public-API inputs retain the streaming fallback.
        let prefix = if name.len() <= normalized.len() - 2 {
            normalized[0] = b',';
            copy_lowercase(name.as_bytes(), &mut normalized[1..name.len() + 1]);
            normalized[name.len() + 1] = b'.';
            Some(&normalized[..name.len() + 2])
        } else {
            None
        };
        for symbol in &module.symbols {
            let (symbol, lowercase) = match &symbol.name {
                ImportName::Name(name) => (name.as_bytes(), true),
                ImportName::Ordinal(ordinal) => {
                    let mut at = digits.len();
                    let mut value = *ordinal;
                    loop {
                        at -= 1;
                        digits[at] = b'0' + (value % 10) as u8;
                        value /= 10;
                        if value == 0 {
                            break;
                        }
                    }
                    digits[at - 3..at].copy_from_slice(b"ord");
                    (&digits[at - 3..], false)
                }
            };
            if let Some(prefix) = prefix {
                digest.import(&prefix[usize::from(first)..], symbol, lowercase);
            } else {
                if !first {
                    digest.update(b",");
                }
                digest.update_ascii_lowercase(name.as_bytes());
                digest.update(b".");
                digest.append(symbol, lowercase);
            }
            first = false;
        }
    }
    (!first).then(|| digest.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::pe::{ImportSymbol, calculate_imphash};

    #[test]
    fn sprint90_batch_overflows_preserve_imports_at_every_byte_offset() {
        let bytes: Vec<_> = (0..=255).cycle().take(2049).collect();
        for occupied in 0..=1024 {
            for length in [0, 1, 17, 63, 64, 65, 1023, 1024, 1025, 2049] {
                let mut digest = ImportDigest::new();
                digest.update(&bytes[..occupied]);
                digest.import(b",component.", &bytes[..length], true);
                digest.import(b",another.", b"LAST", true);
                let mut expected = bytes[..occupied].to_vec();
                expected.extend_from_slice(b",component.");
                expected.extend(bytes[..length].to_ascii_lowercase());
                expected.extend_from_slice(b",another.last");
                assert_eq!(
                    hex(&digest.finalize()),
                    crate::hashes::md5(&expected),
                    "{occupied}/{length}"
                );
            }
        }
    }

    #[test]
    fn mixed_import_sizes_preserve_partial_md5_blocks_and_oversized_fallbacks() {
        let imports: Vec<_> = [15, 48, 49, 63, 64, 65, 997, 998, 999, 1024, 1025]
            .into_iter()
            .map(|length| {
                module(
                    "MiXeD.DLL",
                    [
                        ImportName::Name(format!("{}É", "Export".repeat(length / 6))),
                        ImportName::Ordinal(u16::MAX),
                        ImportName::Name(String::new()),
                    ],
                )
            })
            .collect();
        assert_eq!(imphash(&imports), calculate_imphash(&imports));
        let mut repeated = Vec::new();
        for _ in 0..3 {
            repeated.extend(imports.clone());
            assert_eq!(imphash(&repeated), calculate_imphash(&repeated));
        }
    }

    #[test]
    fn paired_import_writes_cover_exact_capacity_and_oversized_fallbacks() {
        let bytes: Vec<_> = (0..=255).cycle().take(4097).collect();
        for occupied in [0, 1, 63, 64, 1023, 1024] {
            for prefix_length in [0, 1, 16, 254, 1025] {
                for name_length in [0, 1, 63, 64, 1024, 4097] {
                    for lowercase in [false, true] {
                        let mut digest = ImportDigest::new();
                        digest.update(&bytes[..occupied]);
                        digest.import(&bytes[..prefix_length], &bytes[..name_length], lowercase);
                        let mut expected = bytes[..occupied].to_vec();
                        expected.extend_from_slice(&bytes[..prefix_length]);
                        let mut name = bytes[..name_length].to_vec();
                        if lowercase {
                            name.make_ascii_lowercase();
                        }
                        expected.extend(name);
                        assert_eq!(hex(&digest.finalize()), crate::hashes::md5(&expected));
                    }
                }
            }
        }
    }

    #[test]
    fn batched_fragments_preserve_normalization_at_every_buffer_boundary() {
        let bytes: Vec<_> = (0..=255).cycle().take(4097).collect();
        for length in [0, 1, 63, 64, 65, 1023, 1024, 1025, 2049, 4097] {
            for width in [1, 3, 63, 64, 65, 1023, 1024, 1025, 4097] {
                for lowercase in [false, true] {
                    let input = &bytes[..length];
                    let mut expected = b"FRAME|".to_vec();
                    expected.extend(if lowercase {
                        input.to_ascii_lowercase()
                    } else {
                        input.to_vec()
                    });
                    expected.extend_from_slice(b"|Tail");
                    let mut digest = ImportDigest::new();
                    digest.update(b"FRAME|");
                    digest.update(&[]);
                    for chunk in input.chunks(width) {
                        digest.append(chunk, lowercase);
                    }
                    digest.update_ascii_lowercase(&[]);
                    digest.update(b"|Tail");
                    assert_eq!(
                        hex(&digest.finalize()),
                        crate::hashes::md5(&expected),
                        "{length}/{width}/{lowercase}"
                    );
                }
            }
        }
    }

    #[test]
    fn batched_imports_keep_ordinals_unicode_and_long_prefix_order() {
        for prefix in ["A".repeat(253), "B".repeat(254), "é".repeat(1025)] {
            let mut imports = vec![module("empty.dll", [])];
            for index in 0..32 {
                imports.push(module(
                    &format!("{prefix}{index}.DLL"),
                    [
                        ImportName::Name(format!("MixedCase{index}é")),
                        ImportName::Ordinal(0),
                        ImportName::Ordinal(u16::MAX),
                    ],
                ));
            }
            assert_eq!(imphash(&imports), calculate_imphash(&imports));
            let before = imphash(&imports);
            imports.reverse();
            assert_eq!(imphash(&imports), calculate_imphash(&imports));
            assert_ne!(imphash(&imports), before);
        }
    }

    #[test]
    fn reused_scratch_preserves_mixed_module_and_ordinal_boundaries() {
        let imports: Vec<_> = (0..4096)
            .map(|index| {
                let name = match index % 4 {
                    0 => format!("{}.DLL", "A".repeat(254)),
                    1 => "X.OCX".to_owned(),
                    2 => "MiXeD.sys".to_owned(),
                    _ => "short".to_owned(),
                };
                module(
                    &name,
                    [
                        ImportName::Name(format!("Export{index}MiXeD")),
                        ImportName::Ordinal((index * 17) as u16),
                    ],
                )
            })
            .collect();
        assert_eq!(imphash(&imports), calculate_imphash(&imports));
    }

    fn module(name: &str, names: impl IntoIterator<Item = ImportName>) -> ImportModule {
        ImportModule {
            name: name.into(),
            symbols: names
                .into_iter()
                .map(|name| ImportSymbol {
                    name,
                    hint: None,
                    thunk_rva: 0,
                    thunk_offset: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn independent_vectors_and_empty_imports() {
        let imports = [module(
            "KERNEL32.DLL",
            [
                ImportName::Name("CreateFileW".into()),
                ImportName::Name("CloseHandle".into()),
            ],
        )];
        assert_eq!(
            imphash(&imports).as_deref(),
            Some("70175d7d618f00ce5f32db507f3a4aca")
        );
        assert_eq!(
            imphash(&[module("fixture.dll", [ImportName::Ordinal(12)])]).as_deref(),
            Some("f26ac7990ed41f8533ea029ad4f61e56")
        );
        assert_eq!(imphash(&[]), None);
        assert_eq!(imphash(&[module("empty.dll", [])]), None);
        assert_eq!(imphash_bytes(&[]), None);
        assert_eq!(imphash_bytes(&[module("empty.dll", [])]), None);
        assert_eq!(
            imphash_bytes(&imports).map(|digest| hex(&digest)),
            calculate_imphash(&imports)
        );
    }

    #[test]
    fn streaming_normalization_matches_existing_parser_without_losing_order() {
        for size in [0, 1, 7, 31, 55, 56, 63, 64, 65, 255, 4097] {
            for name in [
                "FIXTURE.DLL",
                "fixture.OCX",
                "fixture.sys",
                "fixture.ext",
                "é.DLL",
                "😀",
            ] {
                let imports = [module(
                    name,
                    [
                        ImportName::Name(format!("Prefix{}éTail", "A".repeat(size))),
                        ImportName::Ordinal(0),
                        ImportName::Ordinal(u16::MAX),
                    ],
                )];
                assert_eq!(
                    imphash(&imports),
                    calculate_imphash(&imports),
                    "{name}, {size}"
                );
                let mut reordered = imports.clone();
                reordered[0].symbols.reverse();
                assert_ne!(imphash(&imports), imphash(&reordered));
            }
        }
    }

    #[test]
    fn module_prefix_boundaries_and_empty_descriptors_preserve_the_import_stream() {
        for length in [0, 1, 63, 64, 253, 254, 255, 256, 4097] {
            let long = format!("{}é.DLL", "A".repeat(length));
            let imports = [
                module("unused.dll", []),
                module("First.OCX", [ImportName::Ordinal(0)]),
                module(
                    &long,
                    [
                        ImportName::Name("CaSeÉ".into()),
                        ImportName::Ordinal(u16::MAX),
                    ],
                ),
                module("another-empty.dll", []),
                module("Last.SYS", [ImportName::Name("End".into())]),
            ];
            assert_eq!(
                imphash(&imports),
                calculate_imphash(&imports),
                "length {length}"
            );
            assert_eq!(imphash(&imports[1..3]), calculate_imphash(&imports[1..3]));
            assert_eq!(imphash(&imports[2..3]), calculate_imphash(&imports[2..3]));
        }
    }

    #[test]
    fn ordinal_updates_preserve_names_and_delimiters_at_buffer_boundaries() {
        for length in [
            0, 1, 63, 64, 65, 123, 124, 125, 253, 254, 255, 256, 1023, 1024, 1025, 4097,
        ] {
            let imports = [
                module("unused.dll", []),
                module(
                    &format!("{}É.OCX", "M".repeat(length)),
                    [
                        ImportName::Name("".into()),
                        ImportName::Name(format!("{}界É", "A".repeat(length))),
                        ImportName::Ordinal(0),
                        ImportName::Ordinal(9),
                        ImportName::Ordinal(10),
                        ImportName::Ordinal(9999),
                        ImportName::Ordinal(u16::MAX),
                    ],
                ),
                module("last.sys", [ImportName::Name("Tail".into())]),
            ];
            assert_eq!(imphash(&imports), calculate_imphash(&imports), "{length}");
        }
        let imports = [module(
            "Repeated.DLL",
            (0..8192).map(|n| {
                if n % 2 == 0 {
                    ImportName::Ordinal(n as u16)
                } else {
                    ImportName::Name(format!("Name{n}"))
                }
            }),
        )];
        assert_eq!(imphash(&imports), calculate_imphash(&imports));
    }

    #[test]
    fn sprint60_profile_imphash() {
        use std::{hint::black_box, time::Instant};
        let imports = [module(
            "Synthetic.DLL",
            (0..4096).map(|i| ImportName::Name(format!("InertFunction{i}"))),
        )];
        let expected = calculate_imphash(&imports);
        assert_eq!(imphash(&imports), expected);
        let iterations = if cfg!(debug_assertions) { 1 } else { 32 };
        for joined in [true, false] {
            let start = Instant::now();
            for _ in 0..iterations {
                black_box(if joined {
                    calculate_imphash(black_box(&imports))
                } else {
                    imphash(black_box(&imports))
                });
            }
            eprintln!(
                "imphash {}: {:.1} us/4096 imports",
                if joined { "joined" } else { "streamed" },
                start.elapsed().as_secs_f64() * 1e6 / iterations as f64
            );
        }
    }

    #[test]
    fn raw_import_digests_preserve_order_normalization_and_long_names() {
        for length in [0, 1, 63, 64, 253, 254, 1023, 1024, 4097] {
            let imports = [
                module("unused.dll", []),
                module(
                    &format!("{}É.OCX", "A".repeat(length)),
                    [
                        ImportName::Name(format!("{}界", "Mixed".repeat(length))),
                        ImportName::Ordinal(u16::MAX),
                    ],
                ),
                module("Last.SYS", [ImportName::Ordinal(0)]),
            ];
            let raw = imphash_bytes(&imports).unwrap();
            assert_eq!(Some(hex(&raw)), calculate_imphash(&imports));
            assert_ne!(imphash_bytes(&imports[..2]), Some(raw));
        }
    }
}
