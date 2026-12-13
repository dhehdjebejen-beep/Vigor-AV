//! Bounded network and email evidence from original or statically decoded text.

use super::{IocKind, MAX_IOCS, ScriptAnalysis, ScriptIoc, mark_limit};
use crate::parsers::network;

pub(super) fn extract_iocs(result: &mut ScriptAnalysis, text: &str, offset_base: usize) {
    let extracted = network::extract_urls_with_status(text, MAX_IOCS);
    if !extracted.complete {
        mark_limit(result, "URL count/value budget");
    }
    for url in extracted.urls {
        add_ioc(
            result,
            IocKind::Url,
            url.value.clone(),
            offset_base.saturating_add(url.offset),
        );
        if let Some(host) = url_host(&url.value) {
            add_host_ioc(result, host, offset_base.saturating_add(url.host_offset));
        }
    }
    extract_email_iocs(result, text, offset_base);
    // Also retain bare hosts and address literals from source and decoded
    // layers. Candidates stay within one token, so unrelated fragments cannot
    // be joined into a synthetic network indicator.
    for (start, raw) in network::host_tokens(text) {
        if raw.starts_with("\\\\") && network::is_network_path(raw) {
            if raw.len() > network::MAX_URL_BYTES {
                mark_limit(result, "network path value budget");
                continue;
            }
            let rest = &raw[2..];
            if let Some((host, path)) = rest.split_once(['/', '\\'])
                && !host.is_empty()
                && !path.is_empty()
            {
                let host = host
                    .replace("[.]", ".")
                    .replace("(.)", ".")
                    .replace("{.}", ".");
                let value = format!("file://{host}/{}", path.replace('\\', "/"));
                add_ioc(
                    result,
                    IocKind::Url,
                    value,
                    offset_base.saturating_add(start),
                );
                add_host_ioc(result, &host, offset_base.saturating_add(start + 2));
            }
            continue;
        }
        let candidate = raw.trim_matches(['.', '=']);
        if candidate.is_empty()
            || candidate.contains("://")
            || candidate.contains("[://]")
            || candidate.contains("[:]//")
        {
            continue;
        }
        let candidate_offset = start + raw.len() - raw.trim_start_matches(['.', '=']).len();
        let (host, host_start) = bare_host(candidate);
        add_host_ioc(
            result,
            host,
            offset_base.saturating_add(candidate_offset + host_start),
        );
    }
}

fn extract_email_iocs(result: &mut ScriptAnalysis, text: &str, offset_base: usize) {
    let bytes = text.as_bytes();
    // Classify each source token once. User-info (including a password) in an
    // ordinary or defanged URL must not turn into a fabricated email address.
    let mut tokens = network::host_tokens(text).map(|(start, token)| {
        let url = ["://", "[:]//", "[://]"]
            .iter()
            .any(|marker| token.contains(marker));
        (start, start + token.len(), url)
    });
    let mut token = tokens.next();
    for at in 0..bytes.len() {
        if bytes[at] != b'@' {
            continue;
        }
        while token.is_some_and(|(_, end, _)| end <= at) {
            token = tokens.next();
        }
        if token.is_some_and(|(start, _, url)| start <= at && url) {
            continue;
        }
        let defanged = at > 0 && bytes[at - 1] == b'[' && bytes.get(at + 1) == Some(&b']');
        let local_end = if defanged { at - 1 } else { at };
        let mut start = local_end;
        while start > 0 && is_email_local_byte(bytes[start - 1]) && !text[..start].ends_with("://")
        {
            start -= 1;
        }
        if start == local_end
            || local_end - start > 64
            || start > 0 && bytes[start - 1] == b'@'
            || text[..start].ends_with("[@]")
        {
            continue;
        }
        let Some(local) = text.get(start..local_end) else {
            continue;
        };
        if text[..start].ends_with("://")
            || text[..start]
                .chars()
                .next_back()
                .is_some_and(|ch| !ch.is_ascii() && ch.is_alphanumeric())
        {
            continue;
        }

        let domain_start = at + if defanged { 2 } else { 1 };
        let mut end = domain_start;
        while end < bytes.len() {
            if ["[.]", "(.)", "{.}"]
                .iter()
                .any(|marker| text[end..].starts_with(marker))
            {
                end += 3;
            } else {
                let ch = text[end..].chars().next().unwrap();
                if !ch.is_alphanumeric() && !matches!(ch, '.' | '-') {
                    break;
                }
                end += ch.len_utf8();
            }
        }
        let mut domain_end = end;
        // Sentence punctuation is often attached to an address in prose.
        while domain_end > domain_start && bytes[domain_end - 1] == b'.' {
            domain_end -= 1;
        }
        if domain_end == domain_start
            || bytes.get(end) == Some(&b'@')
            || text[end..].starts_with("[@]")
            || text
                .get(end..)
                .and_then(|suffix| suffix.chars().next())
                .is_some_and(|ch| !ch.is_ascii() && ch.is_alphanumeric())
        {
            continue;
        }
        let Some(raw_domain) = text.get(domain_start..domain_end) else {
            continue;
        };
        if raw_domain.len() > 3 * 253 {
            continue;
        }
        let domain = raw_domain
            .replace("[.]", ".")
            .replace("(.)", ".")
            .replace("{.}", ".");
        let domain = domain.trim_end_matches('.');
        if !is_domain(domain) {
            continue;
        }
        let value_start = if bytes.get(end) == Some(&b'\'') {
            if bytes[start] == b'\'' {
                start + 1
            } else if let Some(assignment) = local.rfind("='") {
                start + assignment + 2
            } else {
                start
            }
        } else {
            start
        };
        let Some(local) = text.get(value_start..local_end) else {
            continue;
        };
        if local.is_empty()
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local.bytes().all(is_email_local_byte)
        {
            continue;
        }
        let value = format!("{local}@{}", domain.to_ascii_lowercase());
        add_ioc(
            result,
            IocKind::Email,
            value,
            offset_base.saturating_add(value_start),
        );
    }
}

fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
                | b'.'
        )
}

fn add_host_ioc(result: &mut ScriptAnalysis, host: &str, offset: usize) {
    // Ordinary source tokens dominate this path. Allocate only for an actual
    // defanged host, and reject names that cannot fit even after normalization.
    if host.len() > 3 * 253 {
        return;
    }
    let normalized = ["[.]", "(.)", "{.}"]
        .iter()
        .any(|marker| host.contains(marker))
        .then(|| {
            host.replace("[.]", ".")
                .replace("(.)", ".")
                .replace("{.}", ".")
        });
    let host = normalized.as_deref().unwrap_or(host).trim_end_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let kind = match ip {
            std::net::IpAddr::V4(_) => IocKind::Ipv4,
            std::net::IpAddr::V6(_) => IocKind::Ipv6,
        };
        add_ioc(result, kind, ip.to_string(), offset);
    } else if is_domain(host) {
        add_ioc(result, IocKind::Domain, host.to_ascii_lowercase(), offset);
    }
}

fn url_host(url: &str) -> Option<&str> {
    let authority = url
        .split_once("://")?
        .1
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?;
    if let Some(host) = authority.strip_prefix('[') {
        return host.split_once(']').map(|(host, _)| host);
    }
    authority.split(':').next()
}

fn bare_host(candidate: &str) -> (&str, usize) {
    let rest = candidate.strip_prefix("//").unwrap_or(candidate);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority
        .rsplit_once(['@', '='])
        .map_or(authority, |(_, host)| host);
    let start = candidate.len() - rest.len() + authority.len() - host.len();
    let authority = host;
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed
            .split_once(']')
            .filter(|(host, tail)| host.parse::<std::net::Ipv6Addr>().is_ok() && valid_port(tail))
            .map_or(("", start), |(host, _)| (host, start + 1));
    }
    if let Some((host, _)) = authority.split_once("[:]") {
        return if valid_port(&authority[host.len()..]) {
            (host, start)
        } else {
            ("", start)
        };
    }
    if authority.matches(':').count() == 1 {
        return authority
            .split_once(':')
            .filter(|(host, _)| valid_port(&authority[host.len()..]))
            .map_or(("", start), |(host, _)| (host, start));
    }
    (authority, start)
}

fn valid_port(tail: &str) -> bool {
    tail.is_empty()
        || tail
            .strip_prefix("[:]")
            .or_else(|| tail.strip_prefix(':'))
            .is_some_and(|port| {
                !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                    && port.parse::<u16>().is_ok()
            })
}

fn is_domain(value: &str) -> bool {
    if value.len() > 253 || !value.contains('.') {
        return false;
    }
    let mut labels = value.split('.');
    if !labels.clone().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|ch| ch.is_alphanumeric() || ch == '-')
    }) {
        return false;
    }
    let suffix = labels.next_back().unwrap_or_default();
    (suffix.len() >= 2 && suffix.chars().all(char::is_alphabetic)) || suffix.starts_with("xn--")
}

fn add_ioc(result: &mut ScriptAnalysis, kind: IocKind, value: String, offset: usize) {
    if value.is_empty()
        || result
            .iocs
            .iter()
            .any(|ioc| ioc.kind == kind && ioc.value == value)
    {
        return;
    }
    if result.iocs.len() >= MAX_IOCS || value.len() > network::MAX_URL_BYTES {
        mark_limit(result, "IOC count/value budget");
        return;
    }
    result.iocs.push(ScriptIoc {
        kind,
        value: value.clone(),
        offset: Some(offset as u64),
    });
    match kind {
        IocKind::Url => result.urls.push(value.clone()),
        IocKind::Ipv4 | IocKind::Ipv6 => result.ips.push(value.clone()),
        IocKind::Email | IocKind::Domain => {}
    }
}
