//! Alternate certificates rebuilt from the draft's test vectors and from OpenSSL's. Each case is a
//! folder holding `outer.der` and the alternates expected of it, `alternate-0.der` onward.

use std::fs;
use std::path::Path;

use alternate_certificates::alternates;

/// Names the case, and whether the alternates rebuilt are exactly the ones expected.
fn run(case: &Path) -> (String, bool) {
    let outer = fs::read(case.join("outer.der")).unwrap();
    let expected: Vec<Vec<u8>> = (0..)
        .map_while(|i| fs::read(case.join(format!("alternate-{i}.der"))).ok())
        .collect();
    let name = case.file_name().unwrap().to_str().unwrap().to_string();
    (name, alternates(&outer).certificates == expected)
}

/// Runs every case in a folder of `tests/examples`: how many, and the names of those that
/// failed.
fn run_all(folder: &str) -> (usize, Vec<String>) {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/examples")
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
    // Its extensions are identified by 2.999.1 and 2.999.2, and const-oid 0.10.3 rejects an
    // identifier under 2 whose second arc is over 39, so the certificate does not decode. The
    // identifiers are valid (X.690 clause 8.19.4), and const-oid is fixed but not yet released
    // (RustCrypto/formats#2594). This fails once that release is in use, because the case passes:
    // expect no failures then.
    assert_eq!(failed, ["unrecognized-issuer-extensions"]);
}

#[test]
fn openssl_vectors() {
    let (count, failed) = run_all("openssl-34225");
    assert_eq!(count, 29);
    assert_eq!(failed, [""; 0]);
}

/// The reasons given for what was left out of a case, which is named with its folder.
fn skipped(case: &str) -> Vec<String> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/examples");
    alternates(&fs::read(folder.join(case).join("outer.der")).unwrap()).skipped
}

#[test]
fn what_is_left_out_is_explained() {
    for (case, reason) in [
        ("draft-03/invalid-altinfo-malformed-der", "did not decode"),
        (
            "draft-03/invalid-common-ext-count-too-large",
            "commonExtensionCount",
        ),
        ("draft-03/invalid-duplicate-sct-extension", "more than one"),
        (
            "draft-03/invalid-outer-sigalg-mismatch",
            "signature algorithm",
        ),
        (
            "draft-03/invalid-outer-subject-unique-id",
            "unique identifier",
        ),
        ("draft-03/invalid-outer-version-v2", "not v3"),
        ("draft-03/invalid-sct-empty-entry", "empty entry"),
        ("draft-03/invalid-sct-list-trailing-bytes", "malformed"),
        (
            "openssl-34225/forbidden_key_usage",
            "2.5.29.15 is not allowed",
        ),
        ("openssl-34225/framing_break", "breaks off"),
        // Rejected for its 2.999 extension, not for the SCT extension's position, which
        // `openssl-34225/sct_not_last` covers. Both reasons below change once const-oid accepts
        // 2.999 (see `draft_vectors`).
        (
            "draft-03/invalid-sct-not-last",
            "certificate does not decode",
        ),
        (
            "draft-03/unrecognized-issuer-extensions",
            "certificate does not decode",
        ),
    ] {
        let skipped = skipped(case);
        assert!(
            matches!(&skipped[..], [only] if only.contains(reason)),
            "{case}: {skipped:?}"
        );
    }
}

#[test]
fn nothing_is_left_out_of_a_certificate_without_alternates_or_with_good_ones() {
    for case in [
        "draft-03/no-alternate-scts",
        "draft-03/sct-list-interleaving",
        "openssl-34225/not_turducken",
        "openssl-34225/sct_not_last",
    ] {
        assert_eq!(skipped(case), [""; 0], "{case}");
    }
}
