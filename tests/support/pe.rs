//! Inert synthetic PE structures; never executed or taken from real binaries.

pub const PE: usize = 0x80;
pub const OPTIONAL: usize = PE + 24;
pub const IDATA: usize = 0x400;
pub const FIXED_TIME: u64 = 1_800_000_000;

pub fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
pub fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
pub fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
pub fn section_table(plus: bool) -> usize {
    OPTIONAL + if plus { 240 } else { 224 }
}
pub fn directories(plus: bool) -> usize {
    OPTIONAL + if plus { 112 } else { 96 }
}

pub fn directory(bytes: &mut [u8], plus: bool, index: usize, rva: u32, size: u32) {
    let at = directories(plus) + index * 8;
    put32(bytes, at, rva);
    put32(bytes, at + 4, size);
}

pub fn rva(offset: usize) -> u32 {
    0x2000 + (offset - IDATA) as u32
}

pub fn section(
    bytes: &mut [u8],
    offset: usize,
    name: &str,
    address: u32,
    size: u32,
    raw: u32,
    flags: u32,
) {
    bytes[offset..offset + 8].fill(0);
    bytes[offset..offset + name.len()].copy_from_slice(name.as_bytes());
    put32(bytes, offset + 8, size);
    put32(bytes, offset + 12, address);
    put32(bytes, offset + 16, size);
    put32(bytes, offset + 20, raw);
    put32(bytes, offset + 36, flags);
}

pub fn minimal(plus: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x2400];
    bytes[..2].copy_from_slice(b"MZ");
    put16(&mut bytes, 4, 3);
    put16(&mut bytes, 8, 4);
    put32(&mut bytes, 60, PE as u32);
    bytes[PE..PE + 4].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, PE + 4, if plus { 0x8664 } else { 0x14c });
    put16(&mut bytes, PE + 6, 2);
    put32(&mut bytes, PE + 8, 1_700_000_000);
    put16(&mut bytes, PE + 20, if plus { 240 } else { 224 });
    put16(&mut bytes, PE + 22, if plus { 0x22 } else { 0x102 });
    put16(&mut bytes, OPTIONAL, if plus { 0x20b } else { 0x10b });
    put32(&mut bytes, OPTIONAL + 16, 0x1000);
    if plus {
        put64(&mut bytes, OPTIONAL + 24, 0x1_4000_0000);
    } else {
        put32(&mut bytes, OPTIONAL + 28, 0x0040_0000);
    }
    put32(&mut bytes, OPTIONAL + 32, 0x1000);
    put32(&mut bytes, OPTIONAL + 36, 0x200);
    put32(&mut bytes, OPTIONAL + 56, 0x4000);
    put32(&mut bytes, OPTIONAL + 60, 0x200);
    put16(&mut bytes, OPTIONAL + 68, 3);
    put16(&mut bytes, OPTIONAL + 70, 0x140);
    put32(&mut bytes, directories(plus) - 4, 16);
    let table = section_table(plus);
    section(
        &mut bytes,
        table,
        ".text",
        0x1000,
        0x200,
        0x200,
        0x6000_0020,
    );
    section(
        &mut bytes,
        table + 40,
        ".idata",
        0x2000,
        0x2000,
        0x400,
        0xc000_0040,
    );
    bytes
}

pub fn with_imports(plus: bool, modules: &[(&str, &[&str])]) -> Vec<u8> {
    let mut bytes = minimal(plus);
    let descriptor_size = (modules.len() + 1) * 20;
    directory(&mut bytes, plus, 1, 0x2000, descriptor_size as u32);
    let mut cursor = IDATA + descriptor_size + 16;
    let width = if plus { 8 } else { 4 };
    for (index, (dll, names)) in modules.iter().enumerate() {
        let descriptor = IDATA + index * 20;
        put32(&mut bytes, descriptor + 12, rva(cursor));
        bytes[cursor..cursor + dll.len()].copy_from_slice(dll.as_bytes());
        cursor += dll.len() + 1;
        cursor = (cursor + 7) & !7;
        let lookup = cursor;
        cursor += (names.len() + 1) * width;
        let iat = cursor;
        cursor += (names.len() + 1) * width;
        put32(&mut bytes, descriptor, rva(lookup));
        put32(&mut bytes, descriptor + 16, rva(iat));
        for (symbol, name) in names.iter().enumerate() {
            let value = if let Some(ordinal) = name.strip_prefix('#') {
                let ordinal: u16 = ordinal.parse().unwrap();
                (if plus { 1u64 << 63 } else { 1u64 << 31 }) | u64::from(ordinal)
            } else {
                let value = u64::from(rva(cursor));
                put16(&mut bytes, cursor, symbol as u16);
                bytes[cursor + 2..cursor + 2 + name.len()].copy_from_slice(name.as_bytes());
                cursor += name.len() + 3;
                value
            };
            if plus {
                put64(&mut bytes, lookup + symbol * width, value);
                put64(&mut bytes, iat + symbol * width, value);
            } else {
                put32(&mut bytes, lookup + symbol * width, value as u32);
                put32(&mut bytes, iat + symbol * width, value as u32);
            }
        }
    }
    assert!(cursor < bytes.len());
    bytes
}

pub fn with_exports(plus: bool) -> Vec<u8> {
    let mut bytes = minimal(plus);
    directory(&mut bytes, plus, 0, 0x2000, 0x200);
    put32(&mut bytes, IDATA + 4, 1_700_000_000);
    put32(&mut bytes, IDATA + 12, 0x2080);
    put32(&mut bytes, IDATA + 16, 10);
    put32(&mut bytes, IDATA + 20, 4);
    put32(&mut bytes, IDATA + 24, 3);
    put32(&mut bytes, IDATA + 28, 0x2040);
    put32(&mut bytes, IDATA + 32, 0x2050);
    put32(&mut bytes, IDATA + 36, 0x2060);
    put32(&mut bytes, IDATA + 0x40, 0x1000);
    put32(&mut bytes, IDATA + 0x44, 0x20a0);
    // Slot 2 is a sparse hole; slot 3 is ordinal-only.
    put32(&mut bytes, IDATA + 0x4c, 0x1010);
    for (index, (name_rva, ordinal)) in [(0x20c0, 0), (0x20d0, 1), (0x20e0, 0)]
        .into_iter()
        .enumerate()
    {
        put32(&mut bytes, IDATA + 0x50 + index * 4, name_rva);
        put16(&mut bytes, IDATA + 0x60 + index * 2, ordinal);
    }
    for (offset, text) in [
        (0x480, "fixture.dll"),
        (0x4a0, "KERNEL32.Sleep"),
        (0x4c0, "Example"),
        (0x4d0, "Forwarded"),
        (0x4e0, "Alias"),
    ] {
        bytes[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    }
    bytes
}
