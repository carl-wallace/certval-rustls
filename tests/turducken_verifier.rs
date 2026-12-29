//! The server verifier with certificates that carry alternates: OpenSSL's fixtures, in the
//! combinations its own client and server test runs. The outer certificates chain to a classical
//! root and the alternates to an ML-DSA one.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::CertificateError;

use der::{Decode, Encode};
use x509_cert::Certificate;

use certval::CertificationPathSettings;
use certval_rustls::turducken::alternates;
use certval_rustls::{environment_from_trust_anchors, CertvalServerVerifier, RevocationChecking};

const CLASSICAL: &str = "root";
const MLDSA: &str = "mldsa-root";

/// 2027-01-01T00:00:00Z, within the validity of every certificate.
const VALID: u64 = 1_798_761_600;

/// 2037-01-01T00:00:00Z, after all of them expire.
const EXPIRED: u64 = 2_114_380_800;

fn read(name: &str) -> Vec<u8> {
    let folder =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/examples/turducken/openssl-34225-chain");
    fs::read(folder.join(format!("{name}.der"))).unwrap()
}

/// A verifier that trusts `roots`, and has not been asked to try alternates.
fn verifier(roots: &[&str], settings: CertificationPathSettings) -> CertvalServerVerifier {
    let roots = roots.iter().map(|root| read(root));
    let (pe, _) =
        environment_from_trust_anchors(roots, RevocationChecking::Off, &[], None).unwrap();
    CertvalServerVerifier::new(Arc::new(pe), settings).unwrap()
}

/// Verifies the certificate `server`, sent with every intermediate: the reason it was rejected, if
/// it was.
fn verify(
    verifier: &CertvalServerVerifier,
    server: &str,
    server_name: &'static str,
    now: u64,
) -> Result<(), CertificateError> {
    let intermediates = ["classical", "mldsa", "untrusted"]
        .map(|name| CertificateDer::from(read(&format!("{name}-intermediate"))));
    let result = verifier.verify_server_cert(
        &CertificateDer::from(read(server)),
        &intermediates,
        &ServerName::try_from(server_name).unwrap(),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(now)),
    );
    match result {
        Ok(_) => Ok(()),
        Err(rustls::Error::InvalidCertificate(e)) => Err(e),
        Err(e) => panic!("not a certificate error: {e}"),
    }
}

fn offline() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::default();
    settings.set_check_revocation_status(false);
    settings
}

/// Verifies `server` with a verifier that trusts `roots` and tries alternates.
fn verify_offline(server: &str, roots: &[&str]) -> Result<(), CertificateError> {
    let verifier = verifier(roots, offline()).with_alternates();
    verify(&verifier, server, "turducken.example", VALID)
}

#[test]
fn alternates_are_ignored_unless_asked_for() {
    let mldsa = verifier(&[MLDSA], offline());
    assert_eq!(
        verify(&mldsa, "cert", "turducken.example", VALID),
        Err(CertificateError::UnknownIssuer)
    );
    let classical = verifier(&[CLASSICAL], offline());
    assert_eq!(
        verify(&classical, "cert", "turducken.example", VALID),
        Ok(())
    );
}

#[test]
fn server_is_accepted_through_its_own_certificate_or_an_alternate() {
    for roots in [&[CLASSICAL][..], &[MLDSA], &[CLASSICAL, MLDSA]] {
        assert_eq!(verify_offline("cert", roots), Ok(()), "{roots:?}");
    }
    assert_eq!(verify_offline("untrusted-only-cert", &[CLASSICAL]), Ok(()));
}

#[test]
fn an_untrusted_alternate_does_not_hide_a_trusted_one() {
    for server in ["untrusted-first-cert", "good-first-cert"] {
        assert_eq!(verify_offline(server, &[MLDSA]), Ok(()), "{server}");
    }
}

#[test]
fn server_with_no_trusted_alternate_is_rejected() {
    assert_eq!(
        verify_offline("untrusted-only-cert", &[MLDSA]),
        Err(CertificateError::UnknownIssuer)
    );
}

#[test]
fn an_alternate_is_held_to_what_any_certificate_is() {
    let mldsa = verifier(&[MLDSA], offline()).with_alternates();
    assert_eq!(
        verify(&mldsa, "cert", "other.example", VALID),
        Err(CertificateError::NotValidForName)
    );
    assert!(verify(&mldsa, "cert", "turducken.example", EXPIRED).is_err());
    // With revocation checking on, and nothing at hand to say what an alternate's status is.
    let checking = verifier(&[MLDSA], CertificationPathSettings::default()).with_alternates();
    assert!(verify(&checking, "cert", "turducken.example", VALID).is_err());
}

/// An application that admits only the servers whose certificates the ML-DSA intermediate issued.
/// The certificate the server sent names the classical intermediate as its issuer, and is all that
/// rustls has of the server: the alternate that was accepted comes from the observer.
#[test]
fn an_application_authorizes_by_the_alternate_an_observer_is_given() {
    let issuer_of = |certificate: &[u8]| {
        let certificate = Certificate::from_der(certificate).unwrap();
        certificate.tbs_certificate().issuer().clone()
    };
    let admitted_issuer = Certificate::from_der(&read("mldsa-intermediate"))
        .unwrap()
        .tbs_certificate()
        .subject()
        .clone();
    let accepted_targets = Arc::new(Mutex::new(vec![]));
    let observed_targets = accepted_targets.clone();
    let verifier = verifier(&[MLDSA], offline())
        .with_alternates()
        .with_observer(move |path, _| {
            let target = path.target.as_bytes().to_vec();
            observed_targets.lock().unwrap().push(target);
        });

    assert_eq!(
        verify(&verifier, "cert", "turducken.example", VALID),
        Ok(())
    );
    let accepted_targets = accepted_targets.lock().unwrap();
    assert_eq!(accepted_targets.len(), 1);
    let accepted = &accepted_targets[0];

    // The path's target is the alternate, rebuilt, and not the certificate the server sent.
    let sent = read("cert");
    assert_eq!(
        alternates(&sent).certificates,
        std::slice::from_ref(accepted)
    );
    assert_ne!(accepted, &sent);

    // Authorizing by the certificate sent would turn away a server that should be admitted.
    assert_ne!(issuer_of(&sent), admitted_issuer);
    assert_eq!(issuer_of(accepted), admitted_issuer);

    // What the issuer does not set is the same in both.
    let subject_of = |certificate: &[u8]| {
        let certificate = Certificate::from_der(certificate).unwrap();
        certificate.tbs_certificate().subject().to_der().unwrap()
    };
    assert_eq!(subject_of(accepted), subject_of(&sent));
}
