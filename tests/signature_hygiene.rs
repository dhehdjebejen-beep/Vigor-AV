//! Check actual compiled artifacts, not just how indicator source looks.
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Multi-pattern two-byte Horspool search. All prefixes use the shortest probe's width,
/// so a skipped window cannot contain any probe. Full comparisons happen only
/// at candidate bytes; unrelated binary bytes take one shared skip-table lookup
/// instead of one case-insensitive comparison per probe per input byte.
struct ProbeMatcher<'a> {
    probes: &'a [Vec<u8>],
    shortest: usize,
    longest: usize,
    shifts: Vec<usize>,
    candidates: Vec<Vec<usize>>,
}

impl<'a> ProbeMatcher<'a> {
    fn new(probes: &'a [Vec<u8>]) -> Self {
        let shortest = probes.iter().map(Vec::len).min().unwrap();
        assert!(shortest >= 2);
        let mut matcher = Self {
            probes,
            shortest,
            longest: probes.iter().map(Vec::len).max().unwrap(),
            shifts: vec![shortest - 1; 65536],
            candidates: vec![Vec::new(); 65536],
        };
        for (index, probe) in probes.iter().enumerate() {
            for position in 1..shortest {
                for first in [
                    probe[position - 1].to_ascii_lowercase(),
                    probe[position - 1].to_ascii_uppercase(),
                ] {
                    for last in [
                        probe[position].to_ascii_lowercase(),
                        probe[position].to_ascii_uppercase(),
                    ] {
                        let key = usize::from(u16::from_le_bytes([first, last]));
                        let shift = &mut matcher.shifts[key];
                        *shift = (*shift).min(shortest - position - 1);
                    }
                }
            }
            for first in [
                probe[shortest - 2].to_ascii_lowercase(),
                probe[shortest - 2].to_ascii_uppercase(),
            ] {
                for last in [
                    probe[shortest - 1].to_ascii_lowercase(),
                    probe[shortest - 1].to_ascii_uppercase(),
                ] {
                    let key = usize::from(u16::from_le_bytes([first, last]));
                    if matcher.candidates[key].last() != Some(&index) {
                        matcher.candidates[key].push(index);
                    }
                }
            }
        }
        matcher
    }

    fn find(&self, data: &[u8]) -> Option<usize> {
        let mut position = 0;
        while position + self.shortest <= data.len() {
            let key = usize::from(u16::from_le_bytes([
                data[position + self.shortest - 2],
                data[position + self.shortest - 1],
            ]));
            let shift = self.shifts[key];
            if shift == 0 {
                for &index in &self.candidates[key] {
                    let probe = &self.probes[index];
                    if data
                        .get(position..position + probe.len())
                        .is_some_and(|window| window.eq_ignore_ascii_case(probe))
                    {
                        return Some(index);
                    }
                }
            }
            position += shift.max(1);
        }
        None
    }
}

fn scan_reader(
    mut input: impl Read,
    matcher: &ProbeMatcher<'_>,
    chunk_size: usize,
) -> io::Result<Option<usize>> {
    assert!(chunk_size > 0);
    let mut buffer = vec![0; chunk_size + matcher.longest - 1];
    let mut retained = 0;
    loop {
        let count = match input.read(&mut buffer[retained..chunk_size + retained]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            return Ok(None);
        }
        let available = count + retained;
        if let Some(index) = matcher.find(&buffer[..available]) {
            return Ok(Some(index));
        }
        retained = available.min(matcher.longest - 1);
        buffer.copy_within(available - retained..available, 0);
    }
}

fn audit_artifacts(paths: BTreeSet<PathBuf>, matcher: &ProbeMatcher<'_>) -> Vec<String> {
    let mut failures = Vec::new();
    for path in paths {
        match File::open(&path).and_then(|input| scan_reader(input, matcher, 64 * 1024)) {
            Ok(None) => (),
            Ok(Some(_)) => failures.push(format!("plaintext indicator in {}", path.display())),
            Err(error) => failures.push(format!("could not audit {}: {error}", path.display())),
        }
    }
    failures
}

#[test]
fn artifact_audit_reports_unreadable_files_and_content_failures_together() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let missing = manifest.join("missing.exe");
    let unreadable = manifest.join("missing.rlib");
    let probes = [b"[package]".to_vec()];
    let failures = audit_artifacts(
        BTreeSet::from([missing.clone(), unreadable.clone(), manifest.clone()]),
        &ProbeMatcher::new(&probes),
    );
    assert_eq!(failures.len(), 3);
    assert_eq!(
        failures[0],
        format!("plaintext indicator in {}", manifest.display())
    );
    for (failure, path) in failures[1..].iter().zip([missing, unreadable]) {
        assert!(failure.starts_with(&format!("could not audit {}: ", path.display())));
    }
}

#[test]
fn executable_library_and_test_artifacts_do_not_embed_plaintext_indicator_probes() {
    let probes: &[&[u8]] = &[
        // Keep Java/DEX coverage aligned with the native launch gate: Cargo's
        // own artifact audit must also reject these compiled API indicators.
        vigor_scanner::masked_bytes!([
            48, 59, 44, 59, 117, 54, 59, 52, 61, 117, 8, 47, 52, 46, 51, 55, 63
        ]),
        vigor_scanner::masked_bytes!([
            21, 56, 48, 63, 57, 46, 19, 52, 42, 47, 46, 9, 46, 40, 63, 59, 55
        ]),
        vigor_scanner::masked_bytes!([
            9, 57, 40, 51, 42, 46, 31, 52, 61, 51, 52, 63, 23, 59, 52, 59, 61, 63, 40
        ]),
        vigor_scanner::masked_bytes!([
            22, 62, 59, 54, 44, 51, 49, 117, 41, 35, 41, 46, 63, 55, 117, 30, 63, 34, 25, 54, 59,
            41, 41, 22, 53, 59, 62, 63, 40
        ]),
        vigor_scanner::masked_bytes!([
            48, 59, 44, 59, 34, 117, 57, 40, 35, 42, 46, 53, 117, 25, 51, 42, 50, 63, 40
        ]),
        vigor_scanner::masked_bytes!([5, 34, 54, 52, 55, 116, 27, 47, 46, 53, 5, 21, 42, 63, 52]),
        vigor_scanner::masked_bytes!([
            48, 59, 44, 59, 117, 56, 63, 59, 52, 41, 117, 2, 23, 22, 30, 63, 57, 53, 62, 63, 40
        ]),
        vigor_scanner::masked_bytes!([
            19, 52, 23, 63, 55, 53, 40, 35, 30, 63, 34, 25, 54, 59, 41, 41, 22, 53, 59, 62, 63, 40
        ]),
        vigor_scanner::masked_bytes!([
            51, 52, 44, 53, 49, 63, 119, 63, 34, 42, 40, 63, 41, 41, 51, 53, 52
        ]),
        vigor_scanner::masked_bytes!([62, 53, 45, 52, 54, 53, 59, 62, 41, 46, 40, 51, 52, 61]),
        vigor_scanner::masked_bytes!([
            60, 40, 53, 55, 56, 59, 41, 63, 108, 110, 41, 46, 40, 51, 52, 61
        ]),
        vigor_scanner::masked_bytes!([119, 63, 52, 57, 53, 62, 63, 62, 57, 53, 55, 55, 59, 52, 62]),
        // Live audit policy indicators must also stay masked in compiled code.
        vigor_scanner::masked_bytes!([30, 51, 41, 59, 56, 54, 63, 14, 59, 41, 49, 23, 61, 40]),
        vigor_scanner::masked_bytes!([
            30, 51, 41, 59, 56, 54, 63, 8, 63, 61, 51, 41, 46, 40, 35, 14, 53, 53, 54, 41
        ]),
        vigor_scanner::masked_bytes!([30, 51, 41, 59, 56, 54, 63, 25, 23, 30]),
        // Startup-registry defaults and paths are decoded only in memory.
        vigor_scanner::masked_bytes!([47, 41, 63, 40, 51, 52, 51, 46, 116, 63, 34, 63]),
        vigor_scanner::masked_bytes!([
            25, 47, 40, 40, 63, 52, 46, 12, 63, 40, 41, 51, 53, 52, 6, 13, 51, 52, 54, 53, 61, 53,
            52
        ]),
        vigor_scanner::masked_bytes!([
            63, 34, 63, 60, 51, 54, 63, 6, 41, 50, 63, 54, 54, 6, 53, 42, 63, 52, 6, 57, 53, 55,
            55, 59, 52, 62
        ]),
        vigor_scanner::masked_bytes!([
            45, 40, 51, 46, 63, 42, 40, 53, 57, 63, 41, 41, 55, 63, 55, 53, 40, 35
        ]),
        vigor_scanner::masked_bytes!([44, 51, 40, 46, 47, 59, 54, 59, 54, 54, 53, 57, 63, 34]),
        vigor_scanner::masked_bytes!([
            27, 62, 62, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63
        ]),
        vigor_scanner::masked_bytes!([
            9, 63, 46, 119, 23, 42, 10, 40, 63, 60, 63, 40, 63, 52, 57, 63
        ]),
        vigor_scanner::masked_bytes!([
            44, 41, 41, 59, 62, 55, 51, 52, 122, 62, 63, 54, 63, 46, 63, 122, 41, 50, 59, 62, 53,
            45, 41
        ]),
        vigor_scanner::masked_bytes!([
            52, 63, 45, 119, 53, 56, 48, 63, 57, 46, 122, 52, 63, 46, 116, 45, 63, 56, 57, 54, 51,
            63, 52, 46
        ]),
        // Active-document structures need the same runtime-only decoding as
        // API signatures, even when their referenced content is entirely inert.
        vigor_scanner::masked_bytes!([117, 9, 122, 117, 29, 53, 14, 53, 31]),
        vigor_scanner::masked_bytes!([117, 9, 122, 117, 29, 53, 14, 53, 8]),
        vigor_scanner::masked_bytes!([
            102, 62, 62, 63, 22, 51, 52, 49, 122, 62, 62, 63, 9, 63, 40, 44, 51, 57, 63, 103
        ]),
        vigor_scanner::masked_bytes!([
            102, 117, 45, 96, 51, 52, 41, 46, 40, 14, 63, 34, 46, 100, 102, 45, 96, 51, 52, 41, 46,
            40, 14, 63, 34, 46, 100, 30, 31, 27, 15, 14, 21
        ]),
        // Obfuscated synthetic scripts can trigger host AV just like plaintext.
        vigor_scanner::masked_bytes!([
            125, 19, 52, 44, 125, 113, 125, 53, 49, 63, 119, 31, 34, 42, 40, 63, 41, 41, 51, 53,
            52, 125
        ]),
        vigor_scanner::masked_bytes!([
            6, 34, 108, 111, 6, 34, 109, 108, 6, 34, 108, 107, 6, 34, 108, 57, 6, 34, 104, 98
        ]),
        // Instruction fixtures must not be decoded by a foldable local loop.
        vigor_scanner::masked_bytes!([
            63, 18, 209, 94, 127, 58, 90, 90, 90, 85, 95, 155, 146, 87, 217, 154, 91, 107, 154,
            177, 172
        ]),
        // Inert relationship/link fixtures can still trigger document heuristics.
        vigor_scanner::masked_bytes!([14, 59, 40, 61, 63, 46, 23, 53, 62, 63, 103]),
        vigor_scanner::masked_bytes!([117, 15, 8, 19, 122, 114, 50, 46, 46, 42]),
    ];
    // Windows binaries can also contain UTF-16LE indicator literals. Build
    // these probes in memory, preserving the masked fixture policy at rest.
    let probes: Vec<Vec<u8>> = probes
        .iter()
        .flat_map(|probe| {
            [
                probe.to_vec(),
                probe.iter().flat_map(|byte| [*byte, 0]).collect(),
            ]
        })
        .collect();
    let matcher = ProbeMatcher::new(&probes);
    let binary = Path::new(env!("CARGO_BIN_EXE_vigor_scanner"));
    let mut paths = BTreeSet::from([binary.to_owned(), std::env::current_exe().unwrap()]);
    let dependencies = binary.parent().unwrap().join("deps");
    let mut libraries = 0;
    for entry in std::fs::read_dir(dependencies).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("libvigor_scanner-") && name.ends_with(".rlib") {
            paths.insert(path);
            libraries += 1;
            continue;
        }
        // Cargo may build only this test. Audit every available hashed test
        // harness so newly added formats cannot fall outside a name allowlist.
        if name
            .strip_suffix(std::env::consts::EXE_SUFFIX)
            .and_then(|stem| stem.rsplit_once('-').map(|(_, hash)| hash))
            .is_some_and(|hash| {
                !hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        {
            paths.insert(path);
        }
    }
    assert!(libraries > 0);
    let failures = audit_artifacts(paths, &matcher);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn probe_search_matches_reference_across_boundaries_cases_and_short_reads() {
    let probes = vec![
        b"Alpha".to_vec(),
        b"alphabet".to_vec(),
        b"pha!".to_vec(),
        b"other-long-probe".to_vec(),
        b"A\0L\0P\0H\0A\0".to_vec(),
    ];
    let matcher = ProbeMatcher::new(&probes);
    for probe in &probes {
        for padding in 0..32 {
            let mut bytes = vec![0xfe; padding];
            bytes.extend(probe.iter().map(u8::to_ascii_uppercase));
            bytes.extend([0xff; 32]);
            for chunk_size in 1..=32 {
                assert!(
                    scan_reader(bytes.as_slice(), &matcher, chunk_size)
                        .unwrap()
                        .is_some(),
                    "padding {padding}, chunk {chunk_size}"
                );
            }
        }
    }
    let mut seed = 0x9137_4a2du32;
    for length in 0..256 {
        let bytes: Vec<u8> = (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        let expected = probes.iter().any(|probe| {
            bytes
                .windows(probe.len())
                .any(|window| window.eq_ignore_ascii_case(probe))
        });
        for chunk_size in [1, 3, 8, 64] {
            assert_eq!(
                scan_reader(bytes.as_slice(), &matcher, chunk_size)
                    .unwrap()
                    .is_some(),
                expected
            );
        }
    }
    // Prefixes sharing a candidate byte must still be verified completely.
    for bytes in [b"alphx".as_slice(), b"other-long-prob", b"\xff\xff", b""] {
        assert!(scan_reader(bytes, &matcher, 3).unwrap().is_none());
    }
}

#[test]
fn probe_search_propagates_io_errors_and_retries_interrupted_reads() {
    struct InterruptedOnce<R>(bool, R);
    impl<R: Read> Read for InterruptedOnce<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.0, true) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let length = buffer.len().min(2);
            self.1.read(&mut buffer[..length])
        }
    }
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let probes = vec![b"Ordinary".to_vec()];
    let matcher = ProbeMatcher::new(&probes);
    assert_eq!(
        scan_reader(
            InterruptedOnce(false, b"xxoRDINARY".as_slice()),
            &matcher,
            16
        )
        .unwrap(),
        Some(0)
    );
    assert_eq!(
        scan_reader(Broken, &matcher, 16).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn runtime_decoding_preserves_utf8_and_bytes() {
    assert_eq!(vigor_scanner::masked!([57, 59, 60, 153, 243]), "café");
    assert_eq!(vigor_scanner::masked_bytes!([90, 165, 218]), &[0, 255, 128]);
}
