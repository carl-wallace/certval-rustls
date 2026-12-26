//! The name matching in `src/name.rs`, against expected answers and against rustls-webpki's.

use std::str::FromStr;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;

use der::asn1::Ia5String;
use der::asn1::OctetString;
use der::Encode;
use p256::ecdsa::DerSignature;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate;
use spki::EncodePublicKey;
use spki::SubjectPublicKeyInfoOwned;
use spki::SubjectPublicKeyInfoRef;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::Builder;
use x509_cert::builder::CertificateBuilder;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::Extension;
use x509_cert::ext::ToExtension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use x509_cert::TbsCertificate;

use super::dns_name_matches;
use super::is_valid_for;
use crate::path::pdv_certificate;

#[path = "webpki_dns_names.rs"]
mod webpki_dns_names;

use webpki_dns_names::PRESENTED_MATCHES_REFERENCE;

/// A certificate whose common name is `example.com` and whose alternative names are `names`, or
/// that has no such extension when there are none.
struct Profile {
    names: Vec<GeneralName>,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.get_subject()
    }

    fn get_subject(&self) -> Name {
        Name::from_str("CN=example.com").unwrap()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        if self.names.is_empty() {
            // Without any extension the certificate would be v1, which webpki does not read.
            let basic = BasicConstraints {
                ca: false,
                path_len_constraint: None,
            };
            return Ok(vec![basic.to_extension(tbs.subject(), &[])?]);
        }
        Ok(vec![
            SubjectAltName(self.names.clone()).to_extension(tbs.subject(), &[])?
        ])
    }
}

fn certificate(names: Vec<GeneralName>) -> Vec<u8> {
    let key = SigningKey::generate();
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let spki = SubjectPublicKeyInfoOwned::try_from(spki.as_bytes()).unwrap();
    let validity = Validity::from_now(Duration::from_secs(86400)).unwrap();
    CertificateBuilder::new(Profile { names }, SerialNumber::from(1u32), validity, spki)
        .unwrap()
        .build::<_, DerSignature>(&key)
        .unwrap()
        .to_der()
        .unwrap()
}

fn dns(name: &str) -> GeneralName {
    GeneralName::DnsName(Ia5String::new(name).unwrap())
}

fn ip(bytes: &[u8]) -> GeneralName {
    GeneralName::IpAddress(OctetString::new(bytes).unwrap())
}

/// Checks `is_valid_for`'s answer, and that rustls-webpki gives the same.
fn check(names: Vec<GeneralName>, connected_to: &str, expected: bool) {
    let der = certificate(names.clone());
    let server_name = ServerName::try_from(connected_to).unwrap();
    let ours = is_valid_for(&pdv_certificate(&der).unwrap(), &server_name);
    assert_eq!(ours, expected, "{names:?} for {connected_to}");

    let der = CertificateDer::from(der);
    let webpki = webpki::EndEntityCert::try_from(&der)
        .unwrap()
        .verify_is_valid_for_subject_name(&server_name)
        .is_ok();
    assert_eq!(webpki, expected, "webpki, {names:?} for {connected_to}");
}

#[test]
fn dns_names_match_as_webpki_has_them() {
    for (presented, reference, expected) in PRESENTED_MATCHES_REFERENCE {
        assert_eq!(
            dns_name_matches(presented, reference),
            *expected,
            "{presented:?} for {reference:?}"
        );
    }
}

#[test]
fn ip_addresses() {
    let v4 = [192, 0, 2, 1];
    let mut v6 = [0; 16];
    v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    v6[15] = 1;
    let mut mapped = [0; 16];
    mapped[10..12].copy_from_slice(&[0xff, 0xff]);
    mapped[12..].copy_from_slice(&v4);

    check(vec![ip(&v4)], "192.0.2.1", true);
    check(vec![ip(&v4)], "192.0.2.2", false);
    check(vec![ip(&v6)], "2001:db8::1", true);
    check(vec![ip(&v6)], "2001:db8::2", false);
    check(vec![ip(&mapped)], "192.0.2.1", false);
    // An address and a mask, the form name constraints use
    check(
        vec![ip(&[192, 0, 2, 1, 255, 255, 255, 255])],
        "192.0.2.1",
        false,
    );
    // One form never matches the other
    check(vec![dns("192.0.2.1")], "192.0.2.1", false);
    check(vec![ip(&v4)], "example.com", false);
}

#[test]
fn any_name_may_match_and_the_common_name_never_does() {
    let names = vec![ip(&[192, 0, 2, 1]), dns("one.example"), dns("two.example")];
    check(names.clone(), "two.example", true);
    check(names.clone(), "192.0.2.1", true);
    check(names, "example.com", false);
    check(vec![], "example.com", false);
}
