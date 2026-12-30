//! The PKITS end entity certificates, recut as certificates that carry an alternate: each outer
//! certificate is a PKITS RSA certificate, and its alternate is issued by an ML-DSA-65 clone of the
//! same PKITS CA. An outer certificate should get the PKITS verdict under the RSA hierarchy, and
//! its alternate the same verdict under the ML-DSA one.
//!
//! The verdicts come through `CertvalServerVerifier`, as a client's would. A PKITS certificate
//! names no server, so the verifier never accepts one: a certificate whose path is valid is
//! rejected for its name alone, which is how a valid path is told from an invalid one here.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError,
};

use der::Decode;
use x509_cert::{ext::pkix::BasicConstraints, Certificate};

use certval::{
    read_settings, CertFile, CertSource, CertVector, CertificationPathSettings, MemoryCrlSource,
    PkiEnvironment, TaSource,
};
use certval_rustls::{alternates, AlternateChecking, CertvalServerVerifier};

/// The RSA 2048 PKITS hierarchy, which issued the outer certificates.
const RSA: &str = "rsa_2048";

/// The ML-DSA-65 clone of it, which issued the alternates.
const ML_DSA: &str = "ml_dsa_65";

/// The PKITS settings groups, each with its settings file.
const GROUPS: [(&str, &str); 11] = [
    ("default", "default.json"),
    ("1", "settings1.json"),
    ("2", "settings2.json"),
    ("3", "settings3.json"),
    ("4", "settings4.json"),
    ("5", "settings5.json"),
    ("6", "settings6.json"),
    ("7", "settings7.json"),
    ("8", "settings8.json"),
    ("9", "settings9.json"),
    ("10", "settings10.json"),
];

/// One line of `expected.txt`: a certificate validated under a settings group.
struct Case {
    group: String,
    certificate: String,
    /// The PKITS verdict.
    valid: bool,
    /// Why certval's verdict is the opposite of PKITS's, where it is.
    certval_differs: Option<String>,
}

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/examples/turducken/pkits-ml-dsa-65")
}

/// The files of `folder`, by name, each with its contents.
fn files(folder: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

fn cases() -> Vec<Case> {
    fs::read_to_string(folder().join("expected.txt"))
        .unwrap()
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| {
            let mut fields = line.split_whitespace();
            let mut next = || fields.next().unwrap_or_default().to_string();
            let (group, certificate, verdict) = (next(), next(), next());
            let note = fields.collect::<Vec<_>>().join(" ");
            Case {
                group,
                certificate,
                valid: verdict == "valid",
                certval_differs: note.strip_prefix("pittv3 differs: ").map(str::to_string),
            }
        })
        .collect()
}

/// The settings of a PKITS group, with PKITS's time of interest and revocation checked.
fn settings(file: &str) -> CertificationPathSettings {
    let file = folder().join("pkits_settings").join(file);
    read_settings(&Some(file.to_string_lossy().into_owned())).unwrap()
}

/// An environment with the trust anchor, the CA certificates and the CRLs of `hierarchy`.
fn environment(hierarchy: &str) -> Arc<PkiEnvironment> {
    let settings = settings("default.json");
    let hierarchy = folder().join(hierarchy);
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();

    let mut anchors = TaSource::new();
    for (filename, bytes) in files(&hierarchy.join("ta")) {
        anchors.push(CertFile { filename, bytes });
    }
    anchors.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(anchors));

    let mut cas = CertSource::new();
    for (filename, bytes) in files(&hierarchy.join("certs")) {
        cas.push(CertFile { filename, bytes });
    }
    cas.initialize(&settings).unwrap();
    cas.expand_partial_paths(&pe, &settings);
    pe.set_certificate_source(cas);

    let crls = MemoryCrlSource::new();
    for (_name, crl) in files(&hierarchy.join("crls")) {
        // The source refuses a CRL of a kind certval does not process, such as one whose
        // distribution point is named relative to its issuer. The certificates such a CRL covers
        // are among those `expected.txt` says certval differs on.
        crls.add(&crl);
    }
    pe.add_crl_source(Box::new(crls));
    Arc::new(pe)
}

/// Whether `verifier` finds a valid path for the outer certificate `certificate`, or for an
/// alternate of it when the verifier tries those, at the settings' time of interest.
fn has_valid_path(
    verifier: &CertvalServerVerifier,
    certificate: &[u8],
    settings: &CertificationPathSettings,
) -> bool {
    let now = Duration::from_secs(settings.get_time_of_interest().as_unix_secs());
    let result = verifier.verify_server_cert(
        &CertificateDer::from(certificate),
        &[],
        &ServerName::try_from("pkits.example").unwrap(),
        &[],
        UnixTime::since_unix_epoch(now),
    );
    match result {
        // The path was valid, and the certificate names no server.
        Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName)) => true,
        Err(rustls::Error::InvalidCertificate(_)) => false,
        other => panic!("neither a path's verdict nor a name's: {other:?}"),
    }
}

/// Whether `certificate` is a CA's. PKITS validates a few of those as targets, and a verifier
/// refuses one as a peer's certificate whatever its path.
fn is_ca(certificate: &[u8]) -> bool {
    let certificate = Certificate::from_der(certificate).unwrap();
    let basic_constraints = certificate
        .tbs_certificate()
        .get_extension::<BasicConstraints>()
        .unwrap();
    basic_constraints.is_some_and(|(_critical, basic_constraints)| basic_constraints.ca)
}

/// Validates every case under `hierarchy`, trying alternates or not, and returns the cases whose
/// verdict is not the one expected: PKITS's, or its opposite where `expected.txt` says certval
/// differs, and invalid for a CA's certificate.
fn unexpected_verdicts(hierarchy: &str, try_alternates: bool) -> Vec<String> {
    let pe = environment(hierarchy);
    let cases = cases();
    let mut unexpected = vec![];
    for (group, file) in GROUPS {
        let settings = settings(file);
        let verifier = CertvalServerVerifier::new(pe.clone(), settings.clone()).unwrap();
        let verifier = match try_alternates {
            true => verifier.with_alternates(AlternateChecking::OuterFirst),
            false => verifier,
        };
        for case in cases.iter().filter(|case| case.group == group) {
            let outer = fs::read(folder().join("outer").join(&case.certificate)).unwrap();
            let expected = (case.valid != case.certval_differs.is_some()) && !is_ca(&outer);
            let valid = has_valid_path(&verifier, &outer, &settings);
            if valid != expected {
                unexpected.push(format!(
                    "{group} {}: {} (PKITS: {}{}{})",
                    case.certificate,
                    if valid { "valid" } else { "invalid" },
                    if case.valid { "valid" } else { "invalid" },
                    match &case.certval_differs {
                        Some(why) => format!(", certval differs: {why}"),
                        None => String::new(),
                    },
                    if is_ca(&outer) { ", a CA's" } else { "" },
                ));
            }
        }
    }
    unexpected
}

#[test]
fn every_case_is_in_a_known_group() {
    let cases = cases();
    assert_eq!(cases.len(), 243);
    for case in &cases {
        assert!(
            GROUPS.iter().any(|(group, _)| *group == case.group),
            "{} {}",
            case.group,
            case.certificate
        );
    }
}

#[test]
fn each_outer_certificate_yields_its_alternate() {
    let issued = files(&folder().join("alternate"));
    let outer = files(&folder().join("outer"));
    assert_eq!(outer.len(), 219);
    assert_eq!(issued.len(), outer.len());
    for ((name, outer), (issued_name, issued)) in outer.iter().zip(&issued) {
        assert_eq!(name, issued_name);
        let rebuilt = alternates(outer);
        assert!(rebuilt.skipped.is_empty(), "{name}: {:?}", rebuilt.skipped);
        assert_eq!(rebuilt.certificates, std::slice::from_ref(issued), "{name}");
    }
}

#[test]
fn outer_certificates_get_the_pkits_verdicts() {
    let unexpected = unexpected_verdicts(RSA, false);
    assert!(unexpected.is_empty(), "{}", unexpected.join("\n"));
}

#[test]
fn alternates_get_the_pkits_verdicts() {
    let unexpected = unexpected_verdicts(ML_DSA, true);
    assert!(unexpected.is_empty(), "{}", unexpected.join("\n"));
}

#[test]
fn no_outer_certificate_has_a_path_in_the_other_hierarchy() {
    // Without alternates tried, nothing chains to the ML-DSA anchor.
    let pe = environment(ML_DSA);
    let settings = settings("default.json");
    let verifier = CertvalServerVerifier::new(pe, settings.clone()).unwrap();
    for (name, outer) in files(&folder().join("outer")) {
        assert!(!has_valid_path(&verifier, &outer, &settings), "{name}");
    }
}
