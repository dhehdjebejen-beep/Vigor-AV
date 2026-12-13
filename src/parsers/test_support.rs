//! Inert format fixtures. No fixture contains a runnable program or live malware.
#![allow(dead_code)]

#[path = "test_support/deep.rs"]
pub mod deep;

pub fn put16(b: &mut [u8], p: usize, v: u16, big: bool) {
    b[p..p + 2].copy_from_slice(&if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    });
}
pub fn put32(b: &mut [u8], p: usize, v: u32, big: bool) {
    b[p..p + 4].copy_from_slice(&if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    });
}
pub fn put64(b: &mut [u8], p: usize, v: u64, big: bool) {
    b[p..p + 8].copy_from_slice(&if big {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    });
}

/// A minimal inert PE32 used to verify archive content inspection.
pub fn pe_minimal() -> Vec<u8> {
    const PE: usize = 0x80;
    const OPTIONAL: usize = PE + 24;
    let mut b = vec![0; 0x400];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 60, PE as u32, false);
    b[PE..PE + 4].copy_from_slice(b"PE\0\0");
    put16(&mut b, PE + 4, 0x14c, false);
    put16(&mut b, PE + 6, 1, false);
    put32(&mut b, PE + 8, 1_700_000_000, false);
    put16(&mut b, PE + 20, 224, false);
    put16(&mut b, PE + 22, 0x102, false);
    put16(&mut b, OPTIONAL, 0x10b, false);
    put32(&mut b, OPTIONAL + 16, 0x1000, false);
    put32(&mut b, OPTIONAL + 28, 0x0040_0000, false);
    put32(&mut b, OPTIONAL + 32, 0x1000, false);
    put32(&mut b, OPTIONAL + 36, 0x200, false);
    put32(&mut b, OPTIONAL + 56, 0x2000, false);
    put32(&mut b, OPTIONAL + 60, 0x200, false);
    put16(&mut b, OPTIONAL + 68, 3, false);
    put32(&mut b, OPTIONAL + 92, 16, false);
    let section = OPTIONAL + 224;
    b[section..section + 5].copy_from_slice(b".text");
    put32(&mut b, section + 8, 0x200, false);
    put32(&mut b, section + 12, 0x1000, false);
    put32(&mut b, section + 16, 0x200, false);
    put32(&mut b, section + 20, 0x200, false);
    put32(&mut b, section + 36, 0x6000_0020, false);
    b
}

pub fn elf(wide: bool, big: bool) -> Vec<u8> {
    let mut b = vec![0; 0x800];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = if wide { 2 } else { 1 };
    b[5] = if big { 2 } else { 1 };
    b[6] = 1;
    put16(&mut b, 16, 2, big);
    put16(&mut b, 18, if wide { 62 } else { 3 }, big);
    put32(&mut b, 20, 1, big);
    let (header, phsize, shsize, tail) = if wide {
        (64, 56, 64, 52)
    } else {
        (52, 32, 40, 40)
    };
    if wide {
        put64(&mut b, 24, 0x400200, big);
        put64(&mut b, 32, header as u64, big);
        put64(&mut b, 40, 0x400, big);
    } else {
        put32(&mut b, 24, 0x400200, big);
        put32(&mut b, 28, header as u32, big);
        put32(&mut b, 32, 0x400, big);
    }
    for (p, n) in [
        (tail, header),
        (tail + 2, phsize),
        (tail + 4, 1),
        (tail + 6, shsize),
        (tail + 8, 3),
        (tail + 10, 2),
    ] {
        put16(&mut b, p, n as u16, big);
    }
    put32(&mut b, header, 1, big);
    if wide {
        put32(&mut b, header + 4, 5, big);
        for (p, v) in [
            (8, 0x200),
            (16, 0x400200),
            (32, 512),
            (40, 512),
            (48, 0x100),
        ] {
            put64(&mut b, header + p, v, big);
        }
    } else {
        for (p, v) in [
            (4, 0x200),
            (8, 0x400200),
            (16, 512),
            (20, 512),
            (24, 5),
            (28, 0x100),
        ] {
            put32(&mut b, header + p, v, big);
        }
    }
    for (i, name, kind, flags, addr, offset, size) in [
        (1, 1, 1, 6, 0x400200, 0x200, 512),
        (2, 7, 3, 0, 0, 0x700, 17),
    ] {
        let p = 0x400 + i * shsize;
        put32(&mut b, p, name, big);
        put32(&mut b, p + 4, kind, big);
        if wide {
            for (q, v) in [(8, flags), (16, addr), (24, offset), (32, size), (48, 1)] {
                put64(&mut b, p + q, v, big);
            }
        } else {
            for (q, v) in [(8, flags), (12, addr), (16, offset), (20, size), (32, 1)] {
                put32(&mut b, p + q, v as u32, big);
            }
        }
    }
    b[0x700..0x711].copy_from_slice(b"\0.text\0.shstrtab\0");
    b
}

pub fn elf_with_symbols() -> Vec<u8> {
    let mut bytes = elf(true, false);
    const SECTION_TABLE: usize = 0x400;
    const SECTION_SIZE: usize = 64;
    const NAME_TABLE: &[u8] = b"\0.text\0.symtab\0.shstrtab\0";

    put16(&mut bytes, 60, 4, false);
    put16(&mut bytes, 62, 3, false);
    bytes.copy_within(
        SECTION_TABLE + 2 * SECTION_SIZE..SECTION_TABLE + 3 * SECTION_SIZE,
        SECTION_TABLE + 3 * SECTION_SIZE,
    );
    let symtab = SECTION_TABLE + 2 * SECTION_SIZE;
    bytes[symtab..symtab + SECTION_SIZE].fill(0);
    put32(&mut bytes, symtab, 7, false);
    put32(&mut bytes, symtab + 4, 2, false);
    put64(&mut bytes, symtab + 24, 0x720, false);
    put64(&mut bytes, symtab + 32, 24, false);
    put32(&mut bytes, symtab + 40, 3, false);
    put32(&mut bytes, symtab + 44, 1, false);
    put64(&mut bytes, symtab + 48, 8, false);
    put64(&mut bytes, symtab + 56, 24, false);

    let strings = SECTION_TABLE + 3 * SECTION_SIZE;
    put32(&mut bytes, strings, 15, false);
    put64(&mut bytes, strings + 32, NAME_TABLE.len() as u64, false);
    bytes[0x700..0x700 + NAME_TABLE.len()].copy_from_slice(NAME_TABLE);
    bytes[0x720..0x738].fill(0);
    bytes
}

pub fn macho(wide: bool, big: bool) -> Vec<u8> {
    let mut b = vec![0; 0x600];
    put32(&mut b, 0, if wide { 0xfeedfacf } else { 0xfeedface }, big);
    put32(&mut b, 4, if wide { 0x1000007 } else { 7 }, big);
    put32(&mut b, 8, 3, big);
    put32(&mut b, 12, 2, big);
    let (header, segsize, sectsize) = if wide { (32, 72, 80) } else { (28, 56, 68) };
    put32(&mut b, 16, 2, big);
    put32(&mut b, 20, (segsize + sectsize + 24) as u32, big);
    let p = header;
    put32(&mut b, p, if wide { 0x19 } else { 1 }, big);
    put32(&mut b, p + 4, (segsize + sectsize) as u32, big);
    b[p + 8..p + 14].copy_from_slice(b"__TEXT");
    let address = if wide { 0x100000000 } else { 0x1000 };
    if wide {
        for (q, v) in [(24, address), (32, 512), (40, 0x200), (48, 512)] {
            put64(&mut b, p + q, v, big);
        }
        for (q, v) in [(56, 5), (60, 5), (64, 1)] {
            put32(&mut b, p + q, v, big);
        }
    } else {
        for (q, v) in [
            (24, address as u32),
            (28, 512),
            (32, 0x200),
            (36, 512),
            (40, 5),
            (44, 5),
            (48, 1),
        ] {
            put32(&mut b, p + q, v, big);
        }
    }
    let p = header + segsize;
    b[p..p + 6].copy_from_slice(b"__text");
    b[p + 16..p + 22].copy_from_slice(b"__TEXT");
    if wide {
        put64(&mut b, p + 32, address, big);
        put64(&mut b, p + 40, 512, big);
        put32(&mut b, p + 48, 0x200, big);
        put32(&mut b, p + 64, 0x80000400, big);
    } else {
        put32(&mut b, p + 32, address as u32, big);
        put32(&mut b, p + 36, 512, big);
        put32(&mut b, p + 40, 0x200, big);
        put32(&mut b, p + 56, 0x80000400, big);
    }
    let p = header + segsize + sectsize;
    put32(&mut b, p, 0x80000028, big);
    put32(&mut b, p + 4, 24, big);
    b[0x200..0x400].fill(0x90);
    b
}

pub fn fat(wide: bool, big: bool) -> Vec<u8> {
    let mut b = vec![0; 0x2600];
    put32(&mut b, 0, if wide { 0xcafebabf } else { 0xcafebabe }, big);
    put32(&mut b, 4, 2, big);
    let stride = if wide { 32 } else { 20 };
    for i in 0..2 {
        let p = 8 + i * stride;
        put32(&mut b, p, if i == 0 { 7 } else { 0x1000007 }, big);
        put32(&mut b, p + 4, 3, big);
        let offset = (i + 1) * 0x1000;
        if wide {
            put64(&mut b, p + 8, offset as u64, big);
            put64(&mut b, p + 16, 0x600, big);
            put32(&mut b, p + 24, 12, big);
        } else {
            put32(&mut b, p + 8, offset as u32, big);
            put32(&mut b, p + 12, 0x600, big);
            put32(&mut b, p + 16, 12, big);
        }
        b[offset..offset + 0x600].copy_from_slice(&macho(i != 0, false));
    }
    b
}

// Independently straightforward bitwise CRC for fixture production.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb88320
            };
        }
    }
    !crc
}

pub fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    let chunks: Vec<_> = if data.is_empty() {
        vec![data]
    } else {
        data.chunks(65535).collect()
    };
    for (i, c) in chunks.iter().enumerate() {
        b.push(u8::from(i + 1 == chunks.len()));
        b.extend_from_slice(&(c.len() as u16).to_le_bytes());
        b.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
        b.extend_from_slice(c);
    }
    b
}

pub struct ZipEntry {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub compressed: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub descriptor: Option<bool>,
    pub central_extra: Vec<u8>,
    pub local_extra: Vec<u8>,
}
impl ZipEntry {
    pub fn stored(name: impl AsRef<[u8]>, data: &[u8]) -> Self {
        Self {
            name: name.as_ref().into(),
            data: data.into(),
            compressed: data.into(),
            method: 0,
            flags: 0x800,
            descriptor: None,
            central_extra: Vec::new(),
            local_extra: Vec::new(),
        }
    }
    pub fn deflated(name: impl AsRef<[u8]>, data: &[u8]) -> Self {
        Self {
            compressed: stored_deflate(data),
            method: 8,
            ..Self::stored(name, data)
        }
    }
}

pub fn zip(entries: &[ZipEntry]) -> Vec<u8> {
    let mut b = Vec::new();
    let mut central = Vec::new();
    for e in entries {
        let local = b.len() as u32;
        let flags = e.flags | if e.descriptor.is_some() { 8 } else { 0 };
        let mut h = [0; 30];
        h[..4].copy_from_slice(b"PK\x03\x04");
        put16(&mut h, 4, 20, false);
        put16(&mut h, 6, flags, false);
        put16(&mut h, 8, e.method, false);
        if e.descriptor.is_none() {
            put32(&mut h, 14, crc32(&e.data), false);
            put32(&mut h, 18, e.compressed.len() as u32, false);
            put32(&mut h, 22, e.data.len() as u32, false);
        }
        put16(&mut h, 26, e.name.len() as u16, false);
        put16(&mut h, 28, e.local_extra.len() as u16, false);
        b.extend_from_slice(&h);
        b.extend_from_slice(&e.name);
        b.extend_from_slice(&e.local_extra);
        b.extend_from_slice(&e.compressed);
        if let Some(signed) = e.descriptor {
            if signed {
                b.extend_from_slice(b"PK\x07\x08");
            }
            b.extend_from_slice(&crc32(&e.data).to_le_bytes());
            b.extend_from_slice(&(e.compressed.len() as u32).to_le_bytes());
            b.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        }
        let mut h = [0; 46];
        h[..4].copy_from_slice(b"PK\x01\x02");
        put16(&mut h, 6, 20, false);
        put16(&mut h, 8, flags, false);
        put16(&mut h, 10, e.method, false);
        put32(&mut h, 16, crc32(&e.data), false);
        put32(&mut h, 20, e.compressed.len() as u32, false);
        put32(&mut h, 24, e.data.len() as u32, false);
        put16(&mut h, 28, e.name.len() as u16, false);
        put16(&mut h, 30, e.central_extra.len() as u16, false);
        put32(&mut h, 42, local, false);
        central.extend_from_slice(&h);
        central.extend_from_slice(&e.name);
        central.extend_from_slice(&e.central_extra);
    }
    let offset = b.len();
    b.extend_from_slice(&central);
    let mut end = [0; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    put16(&mut end, 8, entries.len() as u16, false);
    put16(&mut end, 10, entries.len() as u16, false);
    put32(&mut end, 12, central.len() as u32, false);
    put32(&mut end, 16, offset as u32, false);
    b.extend_from_slice(&end);
    b
}

pub const FIXED: &[u8] = &[203, 72, 205, 201, 201, 87, 200, 64, 144, 138, 0];
// Generated independently with Python's zlib (raw, default dynamic strategy).
pub const DYNAMIC: &[u8] = &[
    237, 212, 53, 14, 2, 81, 24, 0, 225, 197, 29, 22, 119, 120, 44, 238, 238, 118, 150, 159, 132,
    64, 193, 38, 20, 220, 63, 92, 129, 132, 6, 242, 166, 253, 186, 105, 70, 30, 207, 187, 168, 203,
    245, 37, 234, 38, 182, 45, 74, 0, 0, 0, 62, 3, 195, 225, 116, 185, 61, 94, 159, 63, 16, 12,
    133, 35, 209, 152, 25, 79, 36, 83, 233, 76, 54, 151, 47, 20, 75, 229, 74, 85, 213, 172, 122,
    163, 217, 106, 119, 186, 189, 254, 96, 56, 26, 79, 166, 179, 249, 98, 185, 90, 111, 182, 187,
    253, 225, 120, 58, 255, 74, 7, 0, 0, 255, 7, 252, 7, 0, 0, 254, 3, 0, 128, 110, 192, 127, 0, 0,
    224, 63, 0, 0, 232, 6, 252, 7, 0, 0, 254, 3, 0, 128, 110, 96, 124, 249, 159, 55,
];
pub fn dynamic_data() -> Vec<u8> {
    let mut part = b"alpha beta gamma ".repeat(64);
    part.extend(0..64);
    part.repeat(8)
}
