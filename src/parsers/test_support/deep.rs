//! Inert generated structures shared by unit and scanner regression corpora.
#![allow(dead_code)]

pub fn xor(encoded: &[u8]) -> String {
    vigor_scanner::masked::decode(encoded)
        .into_iter()
        .map(char::from)
        .collect()
}

pub fn pdf(objects: &[&[u8]]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        bytes.extend_from_slice(object);
        bytes.extend_from_slice(b"\nendobj\n");
    }
    let xref = bytes.len();
    bytes.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    bytes
}

pub fn dex(methods: &[(&str, &str)], literals: &[&str]) -> Vec<u8> {
    let mut strings: Vec<&str> = vec!["V"];
    let mut owners = Vec::new();
    for &(owner, name) in methods {
        owners.push(strings.len() as u32);
        strings.push(owner);
        strings.push(name);
    }
    strings.extend_from_slice(literals);
    let string_off = 112;
    let type_off = string_off + strings.len() * 4;
    let proto_off = type_off + (methods.len() + 1) * 4;
    let method_off = proto_off + 12;
    let data_off = method_off + methods.len() * 8;
    let mut bytes = vec![0; data_off];
    bytes[..8].copy_from_slice(b"dex\n035\0");
    for (p, value) in [
        (36, 112),
        (40, 0x1234_5678),
        (56, strings.len()),
        (60, string_off),
        (64, methods.len() + 1),
        (68, type_off),
        (72, 1),
        (76, proto_off),
        (88, methods.len()),
        (92, method_off),
    ] {
        put32(&mut bytes, p, value as u32);
    }
    for (i, owner_index) in owners.into_iter().enumerate() {
        put32(&mut bytes, type_off + (i + 1) * 4, owner_index);
        let p = method_off + i * 8;
        bytes[p..p + 2].copy_from_slice(&((i + 1) as u16).to_le_bytes());
        put32(&mut bytes, p + 4, owner_index + 1);
    }
    for (i, text) in strings.iter().enumerate() {
        let pointer = bytes.len() as u32;
        put32(&mut bytes, string_off + i * 4, pointer);
        let mut length = text.encode_utf16().count() as u32;
        loop {
            let more = length >> 7;
            bytes.push((length as u8 & 0x7f) | if more != 0 { 0x80 } else { 0 });
            if more == 0 {
                break;
            }
            length = more;
        }
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
    }
    let size = bytes.len() as u32;
    put32(&mut bytes, 32, size);
    put32(&mut bytes, 104, size - data_off as u32);
    put32(&mut bytes, 108, data_off as u32);
    bytes
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[derive(Default)]
struct Pool {
    entries: Vec<Vec<u8>>,
}
impl Pool {
    fn push(&mut self, bytes: Vec<u8>) -> u16 {
        self.entries.push(bytes);
        self.entries.len() as u16
    }
    fn utf8(&mut self, value: &str) -> u16 {
        let mut entry = vec![1];
        entry.extend_from_slice(&(value.len() as u16).to_be_bytes());
        entry.extend_from_slice(value.as_bytes());
        self.push(entry)
    }
    fn class(&mut self, value: &str) -> u16 {
        let name = self.utf8(value);
        let mut entry = vec![7];
        entry.extend_from_slice(&name.to_be_bytes());
        self.push(entry)
    }
}

pub fn java(methods: &[(&str, &str)], literals: &[&str]) -> Vec<u8> {
    let mut pool = Pool::default();
    for &(owner, name) in methods {
        let owner = pool.class(owner);
        let name = pool.utf8(name);
        let descriptor = pool.utf8("()V");
        let mut nat = vec![12];
        nat.extend_from_slice(&name.to_be_bytes());
        nat.extend_from_slice(&descriptor.to_be_bytes());
        let nat = pool.push(nat);
        let mut method = vec![10];
        method.extend_from_slice(&owner.to_be_bytes());
        method.extend_from_slice(&nat.to_be_bytes());
        pool.push(method);
    }
    for literal in literals {
        let name = pool.utf8(literal);
        let mut entry = vec![8];
        entry.extend_from_slice(&name.to_be_bytes());
        pool.push(entry);
    }
    let this = pool.class("fixture/DeepProbe");
    let parent = pool.class("java/lang/Object");
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61];
    bytes.extend_from_slice(&((pool.entries.len() + 1) as u16).to_be_bytes());
    for entry in pool.entries {
        bytes.extend_from_slice(&entry);
    }
    for value in [0x21, this, parent, 0, 0, 0, 0] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes
}

/// Owner-qualified network/write/native-load references, with no executable body.
pub fn native_library_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22]),
            xor(&[53, 42, 63, 52, 9, 46, 40, 63, 59, 55]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 52, 51, 53, 117, 60, 51, 54, 63, 117, 28, 51, 54, 63, 41,
            ]),
            xor(&[57, 53, 42, 35]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 9, 35, 41, 46, 63, 55,
            ]),
            xor(&[54, 53, 59, 62]),
        ),
    ]
}

pub fn tls_bridge_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 9, 41, 54, 31,
                40, 40, 53, 40, 18, 59, 52, 62, 54, 63, 40, 97,
            ]),
            xor(&[42, 40, 53, 57, 63, 63, 62]),
        ),
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12,
                51, 63, 45, 97,
            ]),
            xor(&[
                59, 62, 62, 16, 59, 44, 59, 41, 57, 40, 51, 42, 46, 19, 52, 46, 63, 40, 60, 59, 57,
                63,
            ]),
        ),
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 45, 63, 56, 49, 51, 46, 117, 13, 63, 56, 12,
                51, 63, 45, 97,
            ]),
            xor(&[54, 53, 59, 62, 15, 40, 54]),
        ),
    ]
}

pub fn xfa_pdf(xml: &str) -> Vec<u8> {
    let mut stream = format!("<< /Length {} >>\nstream\n", xml.len()).into_bytes();
    stream.extend_from_slice(xml.as_bytes());
    stream.extend_from_slice(b"\nendstream");
    pdf(&[b"<< /Type /Catalog /AcroForm << /XFA 2 0 R >> >>", &stream])
}

/// Inert owner-qualified references; the generated class/DEX has no executable body.
pub fn xml_decoder_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[48, 59, 44, 59, 117, 52, 63, 46, 117, 15, 8, 22]),
            xor(&[53, 42, 63, 52, 9, 46, 40, 63, 59, 55]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 56, 63, 59, 52, 41, 117, 2, 23, 22, 30, 63, 57, 53, 62, 63, 40,
            ]),
            xor(&[102, 51, 52, 51, 46, 100]),
        ),
        (
            xor(&[
                48, 59, 44, 59, 117, 56, 63, 59, 52, 41, 117, 2, 23, 22, 30, 63, 57, 53, 62, 63, 40,
            ]),
            xor(&[40, 63, 59, 62, 21, 56, 48, 63, 57, 46]),
        ),
    ]
}

/// Inert owner-qualified references; the generated class/DEX has no executable body.
pub fn memory_loader_methods() -> Vec<(String, String)> {
    vec![
        (
            xor(&[
                22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 19, 52, 23, 63, 55,
                53, 40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40, 97,
            ]),
            xor(&[102, 51, 52, 51, 46, 100]),
        ),
        (
            xor(&[
                22, 59, 52, 62, 40, 53, 51, 62, 117, 47, 46, 51, 54, 117, 24, 59, 41, 63, 108, 110,
                97,
            ]),
            xor(&[62, 63, 57, 53, 62, 63]),
        ),
        (
            xor(&[
                22, 48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 25, 54, 59, 41, 41, 22, 53, 59, 62,
                63, 40, 97,
            ]),
            xor(&[54, 53, 59, 62, 25, 54, 59, 41, 41]),
        ),
    ]
}
