// Keep the synthetic rule corpus masked on disk and outside test executables.
// Read it once at runtime, matching the built-in rule pack's fixture policy.
type Case = (String, Vec<String>);
pub static CASES: std::sync::LazyLock<Vec<Case>> = std::sync::LazyLock::new(|| {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/rule_cases.tsv.xor");
    let encoded = std::fs::read(path).expect("masked synthetic rule corpus");
    let decoded = String::from_utf8(vigor_scanner::masked::decode(&encoded))
        .expect("UTF-8 synthetic rule corpus");
    decoded
        .lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next().expect("synthetic rule name").to_owned();
            let atoms: Vec<String> = fields.map(str::to_owned).collect();
            assert!(!name.is_empty() && !atoms.is_empty());
            assert!(atoms.iter().all(|atom| !atom.is_empty()));
            (name, atoms)
        })
        .collect()
});
