//! Recognize remote file resources without resolving or opening them.

use std::collections::BTreeSet;

pub(super) const MAX_URL_BYTES: usize = 2048;
const MAX_AUTHORITY_BYTES: usize = 1024;

pub(super) struct UrlExtraction {
    pub urls: Vec<UrlCandidate>,
    pub complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct UrlCandidate {
    /// Normalized, inert URL text. Defanged scheme and dot markers are restored
    /// only in memory so downstream host parsing sees the actual destination.
    pub value: String,
    pub offset: usize,
    /// Exclusive end of the original spelling, before normalization.
    pub end: usize,
    /// Byte offset of the original host spelling, when present.
    pub host_offset: usize,
}

/// Extract common URLs, including the defanged forms used in reports and
/// documents. The returned offsets always refer to the original UTF-8 text.
pub(super) fn extract_urls(text: &str, limit: usize) -> Vec<UrlCandidate> {
    extract_urls_with_status(text, limit).urls
}

pub(super) fn extract_urls_with_status(text: &str, limit: usize) -> UrlExtraction {
    const W_PREFIXES: &[(&str, &str)] = &[
        ("wss://", "wss"),
        ("ws://", "ws"),
        ("wss[:]//", "wss"),
        ("ws[:]//", "ws"),
    ];
    const F_PREFIXES: &[(&str, &str)] =
        &[("file://", "file"), ("ftps://", "ftps"), ("ftp://", "ftp")];
    const S_PREFIXES: &[(&str, &str)] =
        &[("sftp://", "sftp"), ("smb://", "smb"), ("ssh://", "ssh")];
    const H_PREFIXES: &[(&str, &str)] = &[
        ("https[:]//", "https"),
        ("http[:]//", "http"),
        ("hxxps[://]", "https"),
        ("hxxp[://]", "http"),
        ("https[://]", "https"),
        ("http[://]", "http"),
        ("https://", "https"),
        ("http://", "http"),
        ("hxxps://", "https"),
        ("hxxp://", "http"),
        ("hxxps[:]//", "https"),
        ("hxxp[:]//", "http"),
    ];
    let mut result = UrlExtraction {
        urls: Vec::new(),
        complete: true,
    };
    let mut seen = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut from = 0;
    while from < text.len() {
        // Examine each source byte once instead of searching the entire suffix
        // separately for every scheme and every match. ASCII prefix bytes are
        // UTF-8 boundaries, so byte scanning cannot split a Unicode character.
        let prefixes = match bytes[from].to_ascii_lowercase() {
            b'h' => H_PREFIXES,
            b'f' => F_PREFIXES,
            b's' => S_PREFIXES,
            b'w' => W_PREFIXES,
            _ => {
                from += 1;
                continue;
            }
        };
        if from > 0 && (bytes[from - 1].is_ascii_alphanumeric() || bytes[from - 1] == b'_') {
            from += 1;
            continue;
        }
        let next = prefixes.iter().find(|(prefix, _)| {
            bytes
                .get(from..from + prefix.len())
                .is_some_and(|value| value.eq_ignore_ascii_case(prefix.as_bytes()))
        });
        let Some((prefix, scheme)) = next else {
            from += 1;
            continue;
        };
        let start = from;
        let prefix_len = prefix.len();
        let tail_start = start + prefix_len;
        let mut end = tail_start;
        let (mut parentheses, mut brackets) = (0usize, 0usize);
        while end < text.len() {
            if text[end..].starts_with("(.)") || text[end..].starts_with("{.}") {
                end += 3;
                continue;
            }
            let ch = text[end..].chars().next().unwrap();
            match ch {
                '(' => parentheses += 1,
                ')' if parentheses > 0 => parentheses -= 1,
                ')' => break,
                '[' => brackets += 1,
                ']' if brackets > 0 => brackets -= 1,
                ']' => break,
                _ => {}
            }
            if ch.is_whitespace()
                || ch.is_control()
                || matches!(ch, '"' | '\'' | '<' | '>' | '{' | '}' | ',' | ';')
            {
                break;
            }
            end += ch.len_utf8();
        }
        from = end;
        while end > start
            && matches!(
                text.as_bytes()[end - 1],
                b'.' | b',' | b'!' | b'?' | b';' | b':'
            )
        {
            end -= 1;
        }
        if end <= start + prefix_len {
            continue;
        }
        if end - start > MAX_URL_BYTES {
            result.complete = false;
            continue;
        }
        let raw_tail = &text[start + prefix_len..end];
        let host_offset = start + prefix_len + host_offset(raw_tail);
        // Restore defanging only in the authority. Path/query bytes are evidence
        // and may legitimately contain these same marker strings.
        let authority_end = raw_tail.find(['/', '?', '#']).unwrap_or(raw_tail.len());
        let authority = raw_tail[..authority_end]
            .replace("[.]", ".")
            .replace("(.)", ".")
            .replace("{.}", ".")
            .replace("[:]", ":");
        if !valid_authority(&authority) {
            continue;
        }
        let value = format!("{scheme}://{authority}{}", &raw_tail[authority_end..]);
        // Local drive URLs and device paths are not remote network IOCs.
        if *scheme == "file"
            && (!is_network_path(&value) || authority.eq_ignore_ascii_case("localhost"))
        {
            continue;
        }
        if seen.contains(&value) {
            continue;
        }
        if result.urls.len() >= limit {
            result.complete = false;
            break;
        }
        seen.insert(value.clone());
        result.urls.push(UrlCandidate {
            value,
            offset: start,
            end,
            host_offset,
        });
    }
    result
}

/// Validate a typed HTTP(S) action destination without scanning an unbounded
/// resource path on every reference to an indirect PDF string object.
pub(super) fn is_web_destination(value: &str) -> bool {
    let scheme_len = if value
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        8
    } else if value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        7
    } else {
        return false;
    };
    let rest = &value[scheme_len..];
    let end = rest
        .bytes()
        .take(MAX_AUTHORITY_BYTES)
        .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    end < MAX_AUTHORITY_BYTES && valid_authority(&rest[..end])
}

/// Validate the destination before retaining a URL or deriving host IOCs.
/// Keep intranet names, Unicode, user-info and legacy numeric hosts; reject
/// missing hosts, broken brackets, nonnumeric/overflowing ports and path bytes.
fn valid_authority(authority: &str) -> bool {
    if authority
        .chars()
        .any(|ch| ch == '\\' || ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    // A raw `@` separates user information from the host exactly once. An
    // additional one makes the authority ambiguous and must not yield an IOC.
    if authority.match_indices('@').nth(1).is_some() {
        return false;
    }
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let valid_port = |tail: &str| {
        tail.is_empty()
            || tail.strip_prefix(':').is_some_and(|port| {
                port.is_empty()
                    || port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
            })
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        return bracketed.split_once(']').is_some_and(|(host, tail)| {
            host.parse::<std::net::Ipv6Addr>().is_ok() && valid_port(tail)
        });
    }
    let (host, tail) = host_port
        .split_once(':')
        .map_or((host_port, ""), |(host, _)| {
            (host, &host_port[host.len()..])
        });
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && valid_port(tail)
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_'))
        })
}

fn host_offset(authority_and_path: &str) -> usize {
    let authority_end = authority_and_path
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_path.len());
    let authority = &authority_and_path[..authority_end];
    let authority_start = authority.rfind('@').map_or(0, |at| at + 1);
    let host = &authority[authority_start..];
    if host.starts_with('[') {
        authority_start + 1
    } else {
        authority_start
    }
}

/// Walk source tokens without splitting parenthesized/braced dot defanging.
/// Slices and byte offsets refer to the original text, before normalization.
pub(super) fn host_tokens(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while cursor < text.len() {
            let start = cursor;
            while cursor < text.len() {
                let rest = &text[cursor..];
                if rest.starts_with("(.)") || rest.starts_with("{.}") {
                    cursor += 3;
                    continue;
                }
                let ch = rest.chars().next().unwrap();
                if ch.is_whitespace()
                    || ch.is_control()
                    || matches!(
                        ch,
                        '\'' | '"' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';'
                    )
                {
                    let end = cursor;
                    cursor += ch.len_utf8();
                    if end > start {
                        return Some((start, &text[start..end]));
                    }
                    if cursor == text.len() {
                        return None;
                    }
                    break;
                }
                cursor += ch.len_utf8();
            }
            if cursor == text.len() && cursor > start {
                // The final token reached EOF without a delimiter.
                return Some((start, &text[start..cursor]));
            }
        }
        None
    })
}

pub(super) fn is_network_path(path: &str) -> bool {
    let path = path.trim();
    let rest = path
        .strip_prefix("\\\\")
        .or_else(|| path.strip_prefix("//"))
        .or_else(|| {
            path.get(..7)
                .filter(|prefix| prefix.eq_ignore_ascii_case("file://"))?;
            path.get(7..)
        });
    let Some(rest) = rest else { return false };
    let Some((host, tail)) = rest.split_once(['/', '\\']) else {
        return false;
    };
    // UNC evidence uses the same defanged host spellings as URL evidence.
    // Bound the raw spelling before restoring dots; source offsets stay intact.
    if host.len() > 3 * 253 {
        return false;
    }
    let normalized = ["[.]", "(.)", "{.}"]
        .iter()
        .any(|marker| host.contains(marker))
        .then(|| {
            host.replace("[.]", ".")
                .replace("(.)", ".")
                .replace("{.}", ".")
        });
    let host = normalized.as_deref().unwrap_or(host);
    // URL queries/fragments are not share names. UNC paths can contain a '#'
    // literally, so only strip URI components for the file scheme.
    let tail = if path
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"))
    {
        tail.split(['?', '#']).next().unwrap_or_default()
    } else {
        tail
    };
    !host.is_empty()
        && !matches!(host, "." | "?")
        && !host.contains([':', '@', '\0'])
        && valid_authority(host)
        && tail.split(['/', '\\']).next().is_some_and(|share| {
            !share.trim().is_empty()
                && !matches!(share, "." | "..")
                && !share.chars().any(|ch| {
                    ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iteration56_web_destinations_bound_authorities_and_preserve_long_paths() {
        for target in [
            "https://forms.invalid/post",
            "HTTP://user:password@почта.invalid:80/post",
            "https://[2001:db8::8]:443/post",
            "https://host.invalid./post",
        ] {
            assert!(is_web_destination(target), "{target}");
        }
        for target in [
            "https:///post",
            "https://@/post",
            "https://host.invalid:65536/post",
            "https://[2001:db8::8]extra/post",
            "https://user name@host.invalid/post",
            "https://user\u{7f}@host.invalid/post",
            "https://host.invalid\\other.invalid/post",
            "https://host[.]invalid/post",
            "prefix_https://host.invalid/post",
        ] {
            assert!(!is_web_destination(target), "{target}");
        }
        assert!(is_web_destination(&format!(
            "https://host.invalid/{}",
            "資料".repeat(16_384)
        )));
        for padding in ["x", "文"] {
            let target = format!(
                "https://{}@host.invalid/post",
                padding.repeat(MAX_AUTHORITY_BYTES)
            );
            assert!(!is_web_destination(&target));
        }
    }

    #[test]
    fn url_wrappers_and_balanced_path_punctuation_preserve_destinations() {
        let text = "文 [HTTPS://user@docs[.]invalid/a(b)/c[2]?q=(x)] (wss[:]//[2001:db8::9]/socket) ws://host.invalid/chat";
        let result = extract_urls_with_status(text, 3);
        assert!(result.complete);
        assert_eq!(
            result
                .urls
                .iter()
                .map(|url| url.value.as_str())
                .collect::<Vec<_>>(),
            [
                "https://user@docs.invalid/a(b)/c[2]?q=(x)",
                "wss://[2001:db8::9]/socket",
                "ws://host.invalid/chat",
            ]
        );
        for (url, source, host) in [
            (&result.urls[0], "HTTPS", "docs"),
            (&result.urls[1], "wss", "2001"),
            (&result.urls[2], "ws://", "host"),
        ] {
            assert_eq!(url.offset, text.find(source).unwrap());
            assert_eq!(url.host_offset, text.find(host).unwrap());
        }
        assert!(extract_urls("prefix_ws://host.invalid notwss://host.invalid", 8).is_empty());
    }

    #[test]
    fn bare_host_tokens_preserve_defanging_and_skip_all_delimiters() {
        let text = " ;🌐 'one(.)invalid' (two{.}invalid[: ]443), three[.]invalid;";
        let expected = [
            "🌐",
            "one(.)invalid",
            "two{.}invalid[:",
            "]443",
            "three[.]invalid",
        ];
        let tokens: Vec<_> = host_tokens(text).collect();
        assert_eq!(
            tokens.iter().map(|(_, token)| *token).collect::<Vec<_>>(),
            expected
        );
        for (offset, token) in tokens {
            assert_eq!(&text[offset..offset + token.len()], token);
        }
        assert!(host_tokens("; (){}\n🌐").all(|(_, token)| token == "🌐"));
        assert_eq!(host_tokens(";").count(), 0);
        assert_eq!(host_tokens("").count(), 0);
    }

    #[test]
    fn new_url_forms_keep_limits_and_unicode_boundaries_under_mutation() {
        let source = "文 [wss[:]//host[.]invalid/a(b)[c]] bare(.)invalid[: ]443";
        for end in 0..=source.len() {
            if !source.is_char_boundary(end) {
                continue;
            }
            for (start, token) in host_tokens(&source[..end]) {
                assert_eq!(&source[start..start + token.len()], token);
            }
            let result = extract_urls_with_status(&source[..end], 1);
            assert!(
                result
                    .urls
                    .iter()
                    .all(|url| source.is_char_boundary(url.offset)
                        && source.is_char_boundary(url.host_offset))
            );
        }
        let source = format!("{}wss://last.invalid", "wss://same.invalid ".repeat(300));
        assert!(extract_urls_with_status(&source, 2).complete);
        assert!(!extract_urls_with_status(&source, 1).complete);
        let source = format!(
            "wss://host.invalid/{} ws://last.invalid",
            "x".repeat(MAX_URL_BYTES)
        );
        let result = extract_urls_with_status(&source, 2);
        assert!(!result.complete);
        assert_eq!(result.urls[0].value, "ws://last.invalid");
    }

    #[test]
    fn urls_include_defanged_forms_and_keep_original_offsets() {
        let text = "see HXXPS[://]user@host[.]invalid/path, https[:]//203.0.113.4/x";
        let urls = extract_urls(text, 8);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0].value, "https://user@host.invalid/path");
        assert_eq!(urls[0].offset, 4);
        assert_eq!(urls[0].host_offset, 19);
        assert_eq!(urls[1].value, "https://203.0.113.4/x");
        assert_eq!(&text[urls[1].offset..urls[1].offset + 5], "https");
    }

    #[test]
    fn url_extraction_is_bounded_and_keeps_ipv6_brackets() {
        let text = "https://[2001:db8::1]:443/a https://one.invalid https://two.invalid";
        let urls = extract_urls(text, 1);
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].value, "https://[2001:db8::1]:443/a");
        assert_eq!(&text[urls[0].host_offset..][..1], "2");
    }

    #[test]
    fn url_normalization_preserves_paths_queries_and_original_unicode_offsets() {
        let source =
            "é 🌐 HXXPS[:]//user@Host(.)invalid[:]8443/a[.]b?q={.} https[://][2001:db8::1]/x";
        let result = extract_urls_with_status(source, 2);
        assert!(result.complete);
        assert_eq!(result.urls.len(), 2);
        assert_eq!(
            result.urls[0].value,
            "https://user@Host.invalid:8443/a[.]b?q={.}"
        );
        assert_eq!(result.urls[0].offset, source.find("HXXPS").unwrap());
        assert_eq!(result.urls[0].host_offset, source.find("Host").unwrap());
        assert_eq!(result.urls[1].host_offset, source.find("2001").unwrap());
        assert_eq!(result.urls[1].value, "https://[2001:db8::1]/x");
        assert!(extract_urls("nothttps://host.invalid prefix_hxxp://host.invalid", 8).is_empty());
    }

    #[test]
    fn url_limits_are_explicit_and_duplicates_do_not_hide_later_destinations() {
        let text = format!(
            "{}https://last.invalid",
            "https://same.invalid ".repeat(300)
        );
        let result = extract_urls_with_status(&text, 2);
        assert!(result.complete);
        assert_eq!(result.urls.len(), 2);
        assert_eq!(result.urls[1].offset, text.find("https://last").unwrap());
        assert!(!extract_urls_with_status(&text, 1).complete);
        assert!(!extract_urls_with_status(&text, 0).complete);
        assert!(extract_urls_with_status("ordinary Unicode 文本", 0).complete);

        let prefix = "https://host.invalid/";
        let exact = format!("{prefix}{}", "x".repeat(MAX_URL_BYTES - prefix.len()));
        assert_eq!(extract_urls(&exact, 1)[0].value.len(), MAX_URL_BYTES);
        let over = format!("{exact}x https://last.invalid");
        let result = extract_urls_with_status(&over, 2);
        assert!(!result.complete);
        assert_eq!(result.urls.len(), 1);
        assert_eq!(result.urls[0].value, "https://last.invalid");
    }

    #[test]
    fn url_scanning_handles_every_unicode_prefix_and_deterministic_byte_mutation() {
        let source =
            "🌐 https://例え.invalid/資料 hxxps[://]user@host[.]invalid/path https://[::1]/";
        for end in 0..=source.len() {
            if source.is_char_boundary(end) {
                let _ = extract_urls_with_status(&source[..end], 8);
            }
        }
        for index in 0..source.len() {
            let mut bytes = source.as_bytes().to_vec();
            bytes[index] ^= 0xff;
            let text = String::from_utf8_lossy(&bytes);
            for url in extract_urls(&text, 8) {
                assert!(text.is_char_boundary(url.offset));
                assert!(text.is_char_boundary(url.end));
                assert!(text.is_char_boundary(url.host_offset));
                assert!(url.offset < url.end && url.end <= text.len());
                assert!(url.value.len() <= MAX_URL_BYTES);
            }
        }
    }
}
