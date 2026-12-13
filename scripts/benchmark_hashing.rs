//! rustc --edition 2024 -O scripts/benchmark_hashing.rs -o target/hash-bench.exe
//! Run the resulting executable from the workspace; no input files are opened.
#[allow(dead_code, unused_imports)]
#[path = "../src/hashes/mod.rs"]
mod hashes;

fn main() {
    let bytes: Vec<u8> = (0..=255).cycle().take(4 * 1024 * 1024).collect();
    let started = std::time::Instant::now();
    for _ in 0..16 {
        let mut hash = hashes::Sha256::new();
        hash.update(std::hint::black_box(&bytes));
        std::hint::black_box(hash.finalize());
    }
    println!(
        "SHA-256: {:.2} MiB/s ({:.3}s for 64 MiB)",
        64.0 / started.elapsed().as_secs_f64(), started.elapsed().as_secs_f64()
    );
    let started = std::time::Instant::now();
    for _ in 0..16 {
        let mut hash = hashes::StreamingHasher::new();
        hash.update(std::hint::black_box(&bytes));
        std::hint::black_box(hash.finalize());
    }
    println!(
        "All hashes: {:.2} MiB/s ({:.3}s for 64 MiB)",
        64.0 / started.elapsed().as_secs_f64(), started.elapsed().as_secs_f64()
    );
}
