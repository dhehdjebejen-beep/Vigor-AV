//! Literal-only byte transforms. No variable resolution, evaluation or key search.

pub(super) struct Candidate<'a> {
    pub literal: &'a str,
    pub array: bool,
    pub xor: Option<u8>,
}

impl Candidate<'_> {
    pub fn decode(&self) -> Option<Vec<u8>> {
        if self.array {
            self.literal.split(',').map(|s| number(s.trim())).collect()
        } else {
            let digits: Vec<_> = self
                .literal
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if !digits.len().is_multiple_of(2) {
                return None;
            }
            digits
                .chunks_exact(2)
                .map(|p| Some(hex(p[0])? * 16 + hex(p[1])?))
                .collect()
        }
    }
    pub fn decoded_size(&self) -> usize {
        if self.array {
            self.literal.split(',').count()
        } else {
            self.literal
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .count()
                / 2
        }
    }
}

pub(super) fn candidates(text: &str) -> impl Iterator<Item = Candidate<'_>> {
    let bytes = text.as_bytes();
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < bytes.len() {
            let start = at;
            let (end_char, array) = match bytes[at] {
                b'\'' => (b'\'', false),
                b'"' => (b'"', false),
                b'[' => (b']', true),
                b'(' if at > 0 && bytes[at - 1] == b'@' => (b')', true),
                _ => {
                    at += 1;
                    continue;
                }
            };
            at += 1;
            let value = at;
            while at < bytes.len() && bytes[at] != end_char {
                if !array && bytes[at] == b'\\' && at + 1 < bytes.len() {
                    at += 1;
                }
                at += 1;
            }
            if at == bytes.len() {
                continue;
            }
            let literal = &text[value..at];
            at += 1;
            let valid = if array {
                literal.contains(',')
                    && literal.bytes().all(|b| {
                        b.is_ascii_hexdigit()
                            || b.is_ascii_whitespace()
                            || matches!(b, b',' | b'x' | b'X')
                    })
            } else {
                literal.bytes().filter(|b| !b.is_ascii_whitespace()).count() >= 16
                    && literal
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
            };
            if valid {
                return Some(Candidate {
                    literal,
                    array,
                    xor: xor_key(text, start, at),
                });
            }
        }
        None
    })
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|n| n as u8)
}
fn number(token: &str) -> Option<u8> {
    token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .map_or_else(|| token.parse().ok(), |s| u8::from_str_radix(s, 16).ok())
}

fn operator_key(text: &str) -> Option<u8> {
    let lower = text.to_ascii_lowercase();
    let (at, len) = lower
        .find("-bxor")
        .map(|at| (at, 5))
        .or_else(|| lower.find('^').map(|at| (at, 1)))?;
    let value = lower[at + len..].trim_start();
    let end = value
        .bytes()
        .take_while(|b| b.is_ascii_hexdigit() || *b == b'x')
        .count();
    if end == 0
        || value
            .as_bytes()
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    // More than one operation is outside the literal-only subset.
    if lower[at + len..].contains('^') || lower[at + len..].contains("-bxor") {
        return None;
    }
    number(&value[..end])
}

fn xor_key(text: &str, start: usize, end: usize) -> Option<u8> {
    // Restrict association to a directly attached map/pipeline/operator, or a
    // Python generator immediately enclosing this literal. Never borrow a key
    // from a separate statement or unrelated literal.
    let suffix = text[end..].split([';', '\n', '\r']).next().unwrap_or("");
    let suffix: String = suffix.chars().take(256).collect();
    let attached = suffix.trim_start_matches([')', ' ']);
    if attached.starts_with("-bxor")
        || attached.starts_with('^')
        || attached.starts_with('|')
        || attached.starts_with(".map(")
    {
        return operator_key(attached);
    }
    let prefix = text[..start].rsplit([';', '\n', '\r']).next().unwrap_or("");
    if prefix.len() <= 256 && prefix.contains(" for ") && prefix.trim_end().ends_with(" in") {
        return operator_key(prefix);
    }
    None
}
