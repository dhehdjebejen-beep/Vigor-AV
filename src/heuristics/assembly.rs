//! Bounded CLR display-name syntax, used only to explain embedded versions.

/// Four checked u16 components, independent of IPv4 syntax.
pub(crate) fn version(value: &str) -> Option<[u16; 4]> {
    let mut parts = value.split('.');
    let mut result = [0; 4];
    for part in &mut result {
        let value = parts.next()?;
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *part = value.parse().ok()?;
    }
    parts.next().is_none().then_some(result)
}

/// Explain only the exact version token of a complete assembly display name.
/// No assembly/publisher names are trusted, and no URLs or other attributes
/// are suppressed. Work and borrowed context are bounded even on binary input.
pub(crate) fn display_version(text: &str, start: usize, raw: &str) -> bool {
    const MAX_DISPLAY: usize = 4096;
    let bytes = text.as_bytes();
    // Most tokens cannot be a display-name version; avoid scanning their
    // surrounding metadata. The caller supplies a tokenizer's exact span.
    let assigned = raw
        .get(..8)
        .is_some_and(|key| key.eq_ignore_ascii_case("version="));
    let separate_value = raw.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && text
            .get(start.saturating_sub(MAX_DISPLAY)..start)
            .and_then(|prefix| prefix.trim_ascii_end().strip_suffix('='))
            .is_some_and(|key| {
                let key = key.trim_ascii_end();
                key.get(key.len().saturating_sub(7)..)
                    .is_some_and(|key| key.eq_ignore_ascii_case("version"))
            });
    if !assigned && !separate_value {
        return false;
    }
    let boundary = |byte: u8| matches!(byte, 0 | b'\r' | b'\n' | b'\'' | b'"' | b'<' | b'>' | b';');
    let lower = start.saturating_sub(MAX_DISPLAY);
    let begin = match bytes[lower..start].iter().rposition(|&byte| boundary(byte)) {
        Some(at) => lower + at + 1,
        None if lower == 0 => 0,
        None => return false,
    };
    let upper = bytes.len().min(start.saturating_add(MAX_DISPLAY + 1));
    let end = match bytes[start..upper].iter().position(|&byte| boundary(byte)) {
        Some(at) => start + at,
        None if upper == bytes.len() => upper,
        None => return false,
    };
    if end - begin > MAX_DISPLAY {
        return false;
    }
    // Bounds at ASCII delimiters (or EOF) are always UTF-8 boundaries.
    let record = &text[begin..end];
    let display = record.trim_ascii();
    let display_start = begin + record.len() - record.trim_ascii_start().len();
    let Some((name, fields)) = display.split_once(',') else {
        return false;
    };
    let name = name.trim_ascii();
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._- ".contains(&byte))
    {
        return false;
    }
    let mut field_start = display_start + display.len() - fields.len();
    let mut seen = 0u8;
    let mut exact_version = false;
    for field in fields.split(',') {
        let trimmed = field.trim_ascii();
        let trimmed_start = field_start + field.len() - field.trim_ascii_start().len();
        field_start += field.len() + 1;
        let Some((key, value)) = trimmed.split_once('=') else {
            return false;
        };
        let key = key.trim_ascii();
        let value_start = trimmed_start + trimmed.len() - value.trim_ascii_start().len();
        let value = value.trim_ascii();
        let flag = if key.eq_ignore_ascii_case("Version") {
            if version(value).is_none() {
                return false;
            }
            exact_version = (start == trimmed_start || start == value_start)
                && start + raw.len() == value_start + value.len();
            1
        } else if key.eq_ignore_ascii_case("Culture") {
            if !culture(value) {
                return false;
            }
            2
        } else if key.eq_ignore_ascii_case("PublicKeyToken") {
            if !(value.eq_ignore_ascii_case("null")
                || value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return false;
            }
            4
        } else if key.eq_ignore_ascii_case("ProcessorArchitecture") {
            if !["None", "MSIL", "X86", "IA64", "AMD64", "ARM", "ARM64"]
                .iter()
                .any(|known| value.eq_ignore_ascii_case(known))
            {
                return false;
            }
            8
        } else if key.eq_ignore_ascii_case("Retargetable") {
            if !(value.eq_ignore_ascii_case("Yes") || value.eq_ignore_ascii_case("No")) {
                return false;
            }
            16
        } else if key.eq_ignore_ascii_case("ContentType") {
            if !(value.eq_ignore_ascii_case("Default")
                || value.eq_ignore_ascii_case("WindowsRuntime"))
            {
                return false;
            }
            32
        } else {
            return false;
        };
        if seen & flag != 0 {
            return false;
        }
        seen |= flag;
    }
    seen & 7 == 7 && exact_version
}

fn culture(value: &str) -> bool {
    if value.eq_ignore_ascii_case("neutral") {
        return true;
    }
    let mut parts = value.split('-');
    let language = parts.next().unwrap_or_default();
    (2..=8).contains(&language.len())
        && language.bytes().all(|byte| byte.is_ascii_alphabetic())
        && parts.all(|part| {
            (2..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}
