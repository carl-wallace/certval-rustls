//! The verifiers with certificates that carry alternates: OpenSSL's fixtures, in the combinations
//! its own client and server test runs, and as client certificates, which they also permit. The
//! outer certificates chain to a classical root and the alternates to an ML-DSA one.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::CertificateError;

use der::{Decode, Encode};
use x509_cert::Certificate;

use certval::CertificationPathSettings;
use certval_rustls::alternates;
use certval_rustls::{
    environment_from_trust_anchors, AlternateChecking, CertvalClientVerifier,
    CertvalServerVerifier, RevocationChecking,
};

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

/// A server's verifier that trusts `roots`, and has not been asked to try alternates.
fn client_verifier(roots: &[&str], settings: CertificationPathSettings) -> CertvalClientVerifier {
    let roots = roots.iter().map(|root| read(root));
    let (pe, _) =
        environment_from_trust_anchors(roots, RevocationChecking::Off, &[], None).unwrap();
    CertvalClientVerifier::new(Arc::new(pe), settings).unwrap()
}

/// Verifies the certificate `client`, sent with every intermediate: the reason it was rejected, if
/// it was.
fn verify_client(
    verifier: &CertvalClientVerifier,
    client: &str,
    now: u64,
) -> Result<(), CertificateError> {
    let intermediates = ["classical", "mldsa", "untrusted"]
        .map(|name| CertificateDer::from(read(&format!("{name}-intermediate"))));
    let result = verifier.verify_client_cert(
        &CertificateDer::from(read(client)),
        &intermediates,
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
    let verifier = verifier(roots, offline()).with_alternates(AlternateChecking::OuterFirst);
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
    let mldsa = verifier(&[MLDSA], offline()).with_alternates(AlternateChecking::OuterFirst);
    assert_eq!(
        verify(&mldsa, "cert", "other.example", VALID),
        Err(CertificateError::NotValidForName)
    );
    assert!(verify(&mldsa, "cert", "turducken.example", EXPIRED).is_err());
    // With revocation checking on, and nothing at hand to say what an alternate's status is.
    let checking = verifier(&[MLDSA], CertificationPathSettings::default())
        .with_alternates(AlternateChecking::OuterFirst);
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
        .with_alternates(AlternateChecking::OuterFirst)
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

#[test]
fn a_clients_alternates_are_ignored_unless_asked_for() {
    let mldsa = client_verifier(&[MLDSA], offline());
    assert_eq!(
        verify_client(&mldsa, "cert", VALID),
        Err(CertificateError::UnknownIssuer)
    );
    assert_eq!(
        verify_client(
            &mldsa.with_alternates(AlternateChecking::OuterFirst),
            "cert",
            VALID
        ),
        Ok(())
    );
}

#[test]
fn client_is_accepted_through_its_own_certificate_or_an_alternate() {
    for roots in [&[CLASSICAL][..], &[MLDSA], &[CLASSICAL, MLDSA]] {
        let verifier =
            client_verifier(roots, offline()).with_alternates(AlternateChecking::OuterFirst);
        assert_eq!(verify_client(&verifier, "cert", VALID), Ok(()), "{roots:?}");
    }
    let mldsa = client_verifier(&[MLDSA], offline()).with_alternates(AlternateChecking::OuterFirst);
    for client in ["untrusted-first-cert", "good-first-cert"] {
        assert_eq!(verify_client(&mldsa, client, VALID), Ok(()), "{client}");
    }
}

#[test]
fn a_clients_alternate_is_held_to_what_any_certificate_is() {
    let mldsa = client_verifier(&[MLDSA], offline()).with_alternates(AlternateChecking::OuterFirst);
    assert_eq!(
        verify_client(&mldsa, "untrusted-only-cert", VALID),
        Err(CertificateError::UnknownIssuer)
    );
    assert!(verify_client(&mldsa, "cert", EXPIRED).is_err());
    // With revocation checking on, and nothing at hand to say what an alternate's status is.
    let checking = client_verifier(&[MLDSA], CertificationPathSettings::default())
        .with_alternates(AlternateChecking::OuterFirst);
    assert!(verify_client(&checking, "cert", VALID).is_err());
}

/// The certificate a server authorizes a client by is the first that validated, in the order the
/// server chose. The order matters only when both would.
#[test]
fn an_observer_is_given_the_first_client_certificate_that_validated() {
    use AlternateChecking::{InnerFirst, Off, OuterFirst};

    let sent = read("cert");
    let alternate = alternates(&sent).certificates.remove(0);
    for (roots, checking, expected) in [
        (&[MLDSA][..], OuterFirst, &alternate),
        (&[MLDSA], InnerFirst, &alternate),
        (&[CLASSICAL], OuterFirst, &sent),
        (&[CLASSICAL], InnerFirst, &sent),
        (&[CLASSICAL, MLDSA], Off, &sent),
        (&[CLASSICAL, MLDSA], OuterFirst, &sent),
        (&[CLASSICAL, MLDSA], InnerFirst, &alternate),
    ] {
        let accepted_targets = Arc::new(Mutex::new(vec![]));
        let observed_targets = accepted_targets.clone();
        let verifier = client_verifier(roots, offline())
            .with_alternates(checking)
            .with_observer(move |path, _| {
                let target = path.target.as_bytes().to_vec();
                observed_targets.lock().unwrap().push(target);
            });
        assert_eq!(
            verify_client(&verifier, "cert", VALID),
            Ok(()),
            "{roots:?} {checking:?}"
        );
        assert_eq!(
            accepted_targets.lock().unwrap().as_slice(),
            std::slice::from_ref(expected),
            "{roots:?} {checking:?}"
        );
    }
}

/// The certificate sent is damaged so that it has an error of its own, unlike its alternate, whose
/// issuer is not trusted.
#[test]
fn the_error_is_that_of_the_certificate_sent_whatever_the_order() {
    let mut damaged = read("cert");
    *damaged.last_mut().unwrap() ^= 1;
    let intermediates = [CertificateDer::from(read("classical-intermediate"))];
    for checking in [AlternateChecking::OuterFirst, AlternateChecking::InnerFirst] {
        let verifier = client_verifier(&[CLASSICAL], offline()).with_alternates(checking);
        let result = verifier.verify_client_cert(
            &CertificateDer::from(damaged.as_slice()),
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(VALID)),
        );
        assert_eq!(
            result.unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::BadSignature),
            "{checking:?}"
        );
    }
}

/// The certificate sent is damaged, so that it costs two verifications, its own and its issuer's,
/// before its alternate is tried and accepted for two more. One fewer than the four is too few.
#[test]
fn a_certificate_and_its_alternates_share_one_signature_budget() {
    let mut damaged = read("cert");
    *damaged.last_mut().unwrap() ^= 1;
    let intermediates = ["classical", "mldsa"]
        .map(|name| CertificateDer::from(read(&format!("{name}-intermediate"))));
    let verify_within = |budget| {
        client_verifier(&[CLASSICAL, MLDSA], offline())
            .with_alternates(AlternateChecking::OuterFirst)
            .with_signature_budget(budget)
            .verify_client_cert(
                &CertificateDer::from(damaged.as_slice()),
                &intermediates,
                UnixTime::since_unix_epoch(Duration::from_secs(VALID)),
            )
    };
    verify_within(4).unwrap();
    assert!(verify_within(3).is_err());
}
