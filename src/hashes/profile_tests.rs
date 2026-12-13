//! Reproducible inert microbenchmarks; timings are diagnostic, never pass gates.
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
fn sprint88_profile_candidate_lookup() {
    let mut hasher = TlshHasher::new();
    hasher.update(&(0..=255).cycle().take(4096).collect::<Vec<_>>());
    let first = hasher.finalize().unwrap();
    let encoded = first.to_hex();
    let second: TlshHash = encoded
        .to_ascii_lowercase()
        .replace("t1", "T1")
        .parse()
        .unwrap();
    let digest = [0xa5; 32];
    for _ in 0..3 {
        let start = Instant::now();
        for _ in 0..500_000 {
            black_box(black_box(&encoded).parse::<TlshHash>().unwrap());
        }
        eprintln!(
            "TLSH parse: {:.2} million/s",
            0.5 / start.elapsed().as_secs_f64()
        );
        let start = Instant::now();
        for _ in 0..500_000 {
            black_box(black_box(first).distance(black_box(&second), true));
        }
        eprintln!(
            "TLSH distance: {:.2} million/s",
            0.5 / start.elapsed().as_secs_f64()
        );
        let start = Instant::now();
        for _ in 0..500_000 {
            black_box(hex(black_box(&digest)));
        }
        eprintln!(
            "digest hex: {:.2} million/s",
            0.5 / start.elapsed().as_secs_f64()
        );
    }
}

/// Run explicitly when comparing changes; no timing threshold on shared hosts.
#[test]
fn sprint82_profile() {
    use crate::parsers::pe::{ImportModule, ImportName, ImportSymbol};
    #[allow(dead_code, clippy::duplicate_mod)]
    #[path = "../../tests/support/pe.rs"]
    mod pe;
    let imports = [ImportModule {
        name: "Synthetic.DLL".into(),
        symbols: (0..4096)
            .map(|i| ImportSymbol {
                name: ImportName::Name(format!("InertFunction{i}")),
                hint: None,
                thunk_offset: 0,
                thunk_rva: 0,
            })
            .collect(),
    }];
    let mut image = pe::minimal(true);
    image.resize(256 * 1024, 0x65);
    let text = crate::masked!([
        57, 59, 57, 50, 63, 117, 57, 53, 52, 60, 51, 61, 101, 50, 53, 41, 46, 103, 59, 40, 46, 51,
        60, 59, 57, 46, 116, 51, 52, 44, 59, 54, 51, 62, 122, 50, 53, 41, 46, 103, 47, 42, 62, 59,
        46, 63, 41, 116, 51, 52, 44, 59, 54, 51, 62, 96, 110, 110, 105, 122
    ])
    .repeat(4096);
    let mut tlsh = TlshHasher::new();
    tlsh.update(&(0..=255).cycle().take(4096).collect::<Vec<_>>());
    let encoded = tlsh.finalize().unwrap().to_hex();
    for _ in 0..3 {
        let start = Instant::now();
        for _ in 0..256 {
            black_box(imphash_bytes(black_box(&imports)));
        }
        eprintln!(
            "imphash: {:.1} us/4096 imports",
            start.elapsed().as_secs_f64() * 1e6 / 256.0
        );
        let start = Instant::now();
        for _ in 0..64 {
            black_box(authentihash_bytes(black_box(&image)).unwrap());
        }
        eprintln!(
            "authentihash: {:.1} MiB/s",
            16.0 / start.elapsed().as_secs_f64()
        );
        let start = Instant::now();
        for _ in 0..200_000 {
            black_box(black_box(&encoded).parse::<TlshHash>().unwrap());
        }
        eprintln!(
            "TLSH parse: {:.2} million/s",
            0.2 / start.elapsed().as_secs_f64()
        );
        let start = Instant::now();
        for _ in 0..16 {
            black_box(crate::ioc::extract(black_box(text.as_bytes())));
        }
        eprintln!(
            "IOC: {:.1} MiB/s",
            16.0 * text.len() as f64 / 1048576.0 / start.elapsed().as_secs_f64()
        );
    }
}

#[test]
fn sprint60_profile() {
    let mut state = 0x5eed_u32;
    let bytes: Vec<_> = (0..256 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    let iterations = if cfg!(debug_assertions) { 1 } else { 32 };
    let start = Instant::now();
    for _ in 0..iterations {
        let mut hasher = FuzzyHasher::new();
        hasher.update(black_box(&bytes));
        black_box(hasher.finalize().to_hex());
    }
    eprintln!(
        "fuzzy v1: {:.2} MiB/s",
        iterations as f64 * 0.25 / start.elapsed().as_secs_f64()
    );
}
