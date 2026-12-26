//! Alternate certificates rebuilt from the draft's test vectors and from OpenSSL's. Each case is a
//! folder holding `outer.der` and the alternates expected of it, `alternate-0.der` onward.

use std::fs;
use std::path::Path;

use certval_rustls::turducken::alternates;

/// Names the case, and whether the alternates rebuilt are exactly the ones expected.
fn run(case: &Path) -> (String, bool) {
    let outer = fs::read(case.join("outer.der")).unwrap();
    let expected: Vec<Vec<u8>> = (0..)
        .map_while(|i| fs::read(case.join(format!("alternate-{i}.der"))).ok())
        .collect();
    let name = case.file_name().unwrap().to_str().unwrap().to_string();
    (name, alternates(&outer) == expected)
}

/// Runs every case in a folder of `tests/examples/turducken`: how many, and the names of those that
/// failed.
fn run_all(folder: &str) -> (usize, Vec<String>) {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/examples/turducken")
        .join(folder);
    let results: Vec<(String, bool)> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| run(&entry.unwrap().path()))
        .collect();
    let failed = results
        .iter()
        .filter(|(_, passed)| !passed)
        .map(|(name, _)| name.clone())
        .collect();
    (results.len(), failed)
}

#[test]
fn draft_vectors() {
    let (count, failed) = run_all("draft-03");
    assert_eq!(count, 28);
    // This one's extensions are identified by 2.999.1 and 2.999.2, and const-oid refuses an
    // identifier under 2 whose second arc is over 39, so the certificate does not decode. When this
    // fails because the case passes, const-oid has been fixed: expect no failures.
    assert_eq!(failed, ["unrecognized-issuer-extensions"]);
}

#[test]
fn openssl_vectors() {
    let (count, failed) = run_all("openssl-34225");
    assert_eq!(count, 29);
    assert_eq!(failed, [""; 0]);
}
