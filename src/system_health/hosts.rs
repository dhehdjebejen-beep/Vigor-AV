//! Bounded hosts inspection: exact domain boundaries, comments and IPv4/IPv6.
use super::{Audit, Observation, invalid};
#[cfg(windows)]
use std::io::Read;
use std::{io, net::IpAddr};

fn domains() -> &'static [&'static str] {
    crate::masked_slice![
        crate::masked!([
            45, 51, 52, 62, 53, 45, 41, 47, 42, 62, 59, 46, 63, 116, 57, 53, 55
        ]),
        crate::masked!([
            47, 42, 62, 59, 46, 63, 116, 55, 51, 57, 40, 53, 41, 53, 60, 46, 116, 57, 53, 55
        ]),
        crate::masked!([
            62, 53, 45, 52, 54, 53, 59, 62, 116, 55, 51, 57, 40, 53, 41, 53, 60, 46, 116, 57, 53,
            55
        ]),
        crate::masked!([
            55, 51, 57, 40, 53, 41, 53, 60, 46, 47, 42, 62, 59, 46, 63, 116, 57, 53, 55
        ]),
        crate::masked!([
            62, 63, 60, 63, 52, 62, 63, 40, 116, 55, 51, 57, 40, 53, 41, 53, 60, 46, 116, 57, 53,
            55
        ]),
        crate::masked!([49, 59, 41, 42, 63, 40, 41, 49, 35, 116, 57, 53, 55]),
        crate::masked!([49, 59, 41, 42, 63, 40, 41, 49, 35, 116, 40, 47]),
        crate::masked!([59, 44, 59, 41, 46, 116, 57, 53, 55]),
        crate::masked!([59, 44, 61, 116, 57, 53, 55]),
        crate::masked!([56, 51, 46, 62, 63, 60, 63, 52, 62, 63, 40, 116, 57, 53, 55]),
        crate::masked!([63, 41, 63, 46, 116, 57, 53, 55]),
        crate::masked!([
            55, 59, 54, 45, 59, 40, 63, 56, 35, 46, 63, 41, 116, 57, 53, 55
        ]),
        crate::masked!([41, 53, 42, 50, 53, 41, 116, 57, 53, 55]),
        crate::masked!([52, 53, 40, 46, 53, 52, 116, 57, 53, 55]),
        crate::masked!([57, 50, 59, 41, 63, 116, 57, 53, 55]),
        crate::masked!([
            56, 59, 52, 49, 53, 60, 59, 55, 63, 40, 51, 57, 59, 116, 57, 53, 55
        ]),
        crate::masked!([45, 63, 54, 54, 41, 60, 59, 40, 61, 53, 116, 57, 53, 55]),
        crate::masked!([57, 51, 46, 51, 116, 57, 53, 55]),
        crate::masked!([50, 41, 56, 57, 116, 57, 53, 55]),
        crate::masked!([42, 59, 35, 42, 59, 54, 116, 57, 53, 55]),
        crate::masked!([41, 56, 63, 40, 56, 59, 52, 49, 116, 40, 47]),
        crate::masked!([41, 56, 63, 40, 116, 40, 47]),
        crate::masked!([46, 56, 59, 52, 49, 116, 40, 47]),
        crate::masked!([
            59, 54, 40, 59, 48, 50, 51, 56, 59, 52, 49, 116, 57, 53, 55, 116, 41, 59
        ]),
        crate::masked!([59, 54, 59, 50, 54, 51, 116, 57, 53, 55]),
    ]
}

fn protected(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    domains().iter().any(|root| {
        domain == *root
            || domain
                .strip_suffix(root)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn fields(line: &str) -> io::Result<Option<Vec<&str>>> {
    let content = line
        .trim_start_matches('\u{feff}')
        .split('#')
        .next()
        .unwrap_or("");
    let fields: Vec<_> = content.split_whitespace().collect();
    if fields.is_empty() {
        return Ok(None);
    }
    if fields.len() < 2 || fields[0].parse::<IpAddr>().is_err() {
        return Err(invalid("malformed hosts mapping; automatic repair refused"));
    }
    Ok(Some(fields))
}

pub fn inspect(text: &str) -> io::Result<Vec<Observation>> {
    if text.len() > super::recovery::MAX_BYTES || text.contains('\0') {
        return Err(invalid("invalid hosts size/encoding"));
    }
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if let Some(fields) = fields(line)? {
            for domain in &fields[1..] {
                if protected(domain) {
                    found.push(Observation { rule_id: "hosts.protected_domain_override".into(), location: format!("hosts:{}", index + 1),
                        explanation: format!("{domain} maps to {}; may block updates/security or redirect financial traffic; review administrator intent", fields[0]) });
                }
            }
        }
    }
    Ok(found)
}

/// Remove protected aliases only; preserve unrelated aliases and comment lines.
pub fn repair(text: &str) -> io::Result<String> {
    inspect(text)?;
    let mut result = String::new();
    for line in text.split_inclusive('\n') {
        let Some(mapping) = fields(line)? else {
            result.push_str(line);
            continue;
        };
        if !mapping[1..].iter().any(|name| protected(name)) {
            result.push_str(line);
            continue;
        }
        let aliases: Vec<_> = mapping[1..]
            .iter()
            .filter(|name| !protected(name))
            .copied()
            .collect();
        if !aliases.is_empty() {
            result.push_str(mapping[0]);
            result.push('\t');
            result.push_str(&aliases.join(" "));
        }
        if let Some((_, comment)) = line.trim_end_matches(['\r', '\n']).split_once('#') {
            if !aliases.is_empty() {
                result.push(' ');
            }
            result.push('#');
            result.push_str(comment);
        }
        if line.ends_with("\r\n") {
            result.push_str("\r\n");
        } else if line.ends_with('\n') {
            result.push('\n');
        }
    }
    Ok(result)
}

pub(super) fn audit_system(audit: &mut Audit) {
    #[cfg(windows)]
    {
        let result = (|| {
            let root =
                std::env::var_os("SystemRoot").ok_or_else(|| invalid("SystemRoot unavailable"))?;
            let mut text = String::new();
            crate::hardening::open_read_only_regular(
                std::path::PathBuf::from(root).join("System32/drivers/etc/hosts"),
            )?
            .take((super::recovery::MAX_BYTES + 1) as u64)
            .read_to_string(&mut text)?;
            inspect(&text)
        })();
        match result {
            Ok(items) => audit.observations.extend(items),
            Err(error) => audit.issues.push(format!("Hosts: {error}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = audit;
    }
}
