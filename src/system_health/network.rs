//! Static network capability evidence. Imports show capability, never traffic.
use crate::parsers::pe::{ImportModule, ImportName};
use std::collections::BTreeSet;

pub fn imported_network_apis(imports: &[ImportModule]) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    for module in imports {
        let dll = module.name.to_ascii_lowercase();
        if ![
            "ws2_32.dll",
            "wsock32.dll",
            "winhttp.dll",
            "wininet.dll",
            "urlmon.dll",
            "dnsapi.dll",
            "iphlpapi.dll",
        ]
        .contains(&dll.as_str())
        {
            continue;
        }
        for symbol in &module.symbols {
            if let ImportName::Name(name) = &symbol.name {
                seen.insert(format!("{}!{}", module.name, name));
                if seen.len() >= 128 {
                    break;
                }
            }
        }
        if seen.len() >= 128 {
            break;
        }
    }
    seen.into_iter()
        .map(|name| ("network.imported_api".into(), name))
        .collect()
}
