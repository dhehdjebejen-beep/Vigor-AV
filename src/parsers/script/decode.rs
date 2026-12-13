//! Bounded, inert decoding helpers; no evaluation or file writes.
use super::{MAX_DECODED_BYTES, MAX_TRANSFORMS};

pub(super) fn decode_char_codes(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut decoded = String::new();
    let mut groups = Vec::new();
    let mut last_end = 0;
    let mut i = 0;
    while i < bytes.len() {
        let prefix = [
            b"[char]".as_slice(),
            b"chr(",
            crate::masked_bytes!([
                41, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 57, 50, 59, 40, 57, 53, 62, 63, 114
            ]),
        ]
        .into_iter()
        .find(|prefix| bytes[i..].starts_with(prefix));
        let Some(prefix) = prefix else {
            i += 1;
            continue;
        };
        if !decoded.is_empty() && !matches!(text[last_end..i].trim(), "+" | "&" | "") {
            groups.push(std::mem::take(&mut decoded));
        }
        if groups.len() > MAX_TRANSFORMS {
            break;
        }
        let sequence = prefix
            == crate::masked_bytes!([
                41, 46, 40, 51, 52, 61, 116, 60, 40, 53, 55, 57, 50, 59, 40, 57, 53, 62, 63, 114
            ]);
        let mut p = i + prefix.len();
        loop {
            while bytes
                .get(p)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'(')
            {
                p += 1;
            }
            let start = p;
            while bytes
                .get(p)
                .is_some_and(|b| b.is_ascii_hexdigit() || *b == b'x')
            {
                p += 1;
            }
            // Only ASCII was consumed: these are always UTF-8 boundaries.
            let token = &lower[start..p];
            let value = token.strip_prefix("0x").map_or_else(
                || token.parse().ok(),
                |hex| u32::from_str_radix(hex, 16).ok(),
            );
            if let Some(ch) = value.and_then(char::from_u32) {
                decoded.push(ch);
            }
            if decoded.len() > MAX_DECODED_BYTES {
                groups.push(decoded);
                return groups;
            }
            while bytes.get(p).is_some_and(u8::is_ascii_whitespace) {
                p += 1;
            }
            if !sequence || bytes.get(p) != Some(&b',') {
                break;
            }
            p += 1;
        }
        if bytes.get(p) == Some(&b')') {
            p += 1;
        }
        last_end = p;
        i = p.max(i + 1);
    }
    if !decoded.is_empty() {
        groups.push(decoded);
    }
    groups.extend(decode_escaped_chars(text));
    groups
}

fn decode_escaped_chars(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut groups = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !matches!(bytes[i], b'\'' | b'"') {
            i += 1;
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
            }
            i += 1;
        }
        let value = &text[start..i];
        let raw = value.as_bytes();
        let mut out = String::new();
        let mut changed = false;
        let mut p = 0;
        while p < raw.len() {
            let width = if raw[p..].starts_with(b"\\x") {
                2
            } else if raw[p..].starts_with(b"\\u") {
                4
            } else {
                0
            };
            // Only ASCII digits are converted, so malformed escapes containing
            // a Unicode scalar cannot create an invalid string slice.
            if width != 0
                && let Some(digits) = raw.get(p + 2..p + 2 + width)
                && digits.iter().all(u8::is_ascii_hexdigit)
                && let Ok(digits) = std::str::from_utf8(digits)
                && let Ok(number) = u32::from_str_radix(digits, 16)
                && let Some(ch) = char::from_u32(number)
            {
                out.push(ch);
                changed = true;
                p += width + 2;
                continue;
            }
            if raw[p..].starts_with(b"\\\\") {
                out.push('\\');
                p += 2;
                continue;
            }
            let Some(ch) = value[p..].chars().next() else {
                break;
            };
            out.push(ch);
            p += ch.len_utf8();
        }
        if changed {
            groups.push(out);
            if groups.len() > MAX_TRANSFORMS {
                break;
            }
        }
        i = i.saturating_add(1);
    }
    groups
}

pub(super) fn concatenated_strings(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut last_end = 0;
    let mut joined = String::new();
    let mut pieces = 0;
    while i < bytes.len() {
        if !matches!(bytes[i], b'\'' | b'"') {
            i += 1;
            continue;
        }
        let start = i;
        let quote = bytes[i];
        i += 1;
        let value = i;
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
            }
            i += 1;
        }
        if i == bytes.len() {
            break;
        }
        let separator = text[last_end..start].trim();
        if pieces > 0 && matches!(separator, "+" | "&" | ".") {
            joined.push_str(&text[value..i]);
            pieces += 1;
        } else {
            if pieces > 1 {
                out.push(std::mem::take(&mut joined));
            }
            joined.clear();
            joined.push_str(&text[value..i]);
            pieces = 1;
        }
        i += 1;
        last_end = i;
        if out.len() > MAX_TRANSFORMS || joined.len() > MAX_DECODED_BYTES {
            break;
        }
    }
    if pieces > 1 {
        out.push(joined);
    }
    out
}

pub(super) fn base64_candidates(text: &str) -> impl Iterator<Item = (&str, usize)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            if !is_base64_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_base64_byte(bytes[i]) {
                i += 1;
            }
            let length = i - start;
            if length >= 16 && length % 4 != 1 {
                return Some((&text[start..i], start));
            }
        }
        None
    })
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
}

pub(super) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut clean = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        })
        .collect::<Vec<_>>();
    let padding = clean.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 || (padding > 0 && clean.len() % 4 != 0) {
        return None;
    }
    clean.truncate(clean.len() - padding);
    if clean.len() < 16 || clean.len() % 4 == 1 {
        return None;
    }
    let mut output = Vec::with_capacity(clean.len() / 4 * 3);
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in clean {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
            buffer &= (1u32 << bits) - 1;
            if output.len() > MAX_DECODED_BYTES {
                return None;
            }
        }
    }
    if buffer != 0 {
        return None;
    }
    Some(output)
}
