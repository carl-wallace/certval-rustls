//! Handshakes between a rustls client and a rustls server, in memory, with certval verifying the
//! server's certificate, the client's, or both. The hierarchy is made afresh for each test: a
//! root, which the environment trusts, an intermediate, which only the peer sends, and end
//! entities.

use std::str::FromStr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use rustls::server::danger::ClientCertVerifier;
use rustls::CertificateError;
use rustls::ClientConfig;
use rustls::ClientConnection;
use rustls::DistinguishedName;
use rustls::ServerConfig;
use rustls::ServerConnection;
use rustls::SupportedProtocolVersion;

use const_oid::db::rfc5280::ANY_POLICY;
use const_oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use const_oid::db::rfc5280::ID_KP_SERVER_AUTH;
use der::asn1::BitString;
use der::asn1::Ia5String;
use der::asn1::ObjectIdentifier;
use der::Decode;
use der::Encode;
use p256::ecdsa::DerSignature;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use spki::AlgorithmIdentifierOwned;
use spki::EncodePublicKey;
use spki::SubjectPublicKeyInfoOwned;
use spki::SubjectPublicKeyInfoRef;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::Builder;
use x509_cert::builder::CertificateBuilder;
use x509_cert::builder::CrlBuilder;
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::RevokedCert;
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::AuthorityKeyIdentifier;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::pkix::CertificatePolicies;
use x509_cert::ext::pkix::CrlNumber;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::ext::pkix::KeyUsage;
use x509_cert::ext::pkix::KeyUsages;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::ext::Extension;
use x509_cert::ext::ToExtension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Time;
use x509_cert::time::Validity;
use x509_cert::Certificate;
use x509_cert::TbsCertificate;
use x509_ocsp::builder::OcspResponseBuilder;
use x509_ocsp::CertId;
use x509_ocsp::CertStatus;
use x509_ocsp::OcspGeneralizedTime;
use x509_ocsp::SingleResponse;

use certval::CertFile;
use certval::CertSource;
use certval::CertVector;
use certval::CertificationPathSettings;
use certval::PathValidationStatus;
use certval::PkiEnvironment;
use certval::TaSource;
use certval_rustls::environment_from_trust_anchors;
use certval_rustls::CertvalClientVerifier;
use certval_rustls::CertvalServerVerifier;
use certval_rustls::Error;

const DAY: Duration = Duration::from_secs(86400);

/// A throwaway RSA key, for an end entity whose handshake signature is RSA.
const RSA_KEY: &[u8] = include_bytes!("examples/rsa2048.p8");

/// A throwaway 1024-bit RSA key, for an end entity whose key is too short.
const SHORT_RSA_KEY: &[u8] = include_bytes!("examples/rsa1024.p8");

struct Profile {
    issuer: Name,
    subject: Name,
    ca: bool,
    dns_name: Option<&'static str>,
    purpose: Option<ObjectIdentifier>,
    key_usage: Option<KeyUsages>,
    critical_policies: bool,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut e = vec![];
        e.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subject, &e)?);
        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(SubjectKeyIdentifier::try_from(issuer_spk)?.0),
            ..Default::default()
        };
        e.push(aki.to_extension(subject, &e)?);
        let basic = BasicConstraints {
            ca: self.ca,
            path_len_constraint: None,
        };
        e.push(basic.to_extension(subject, &e)?);
        if self.ca {
            let usage = KeyUsages::KeyCertSign | KeyUsages::CRLSign | KeyUsages::DigitalSignature;
            e.push(KeyUsage(usage).to_extension(subject, &e)?);
        } else if let Some(usage) = self.key_usage {
            e.push(KeyUsage(usage.into()).to_extension(subject, &e)?);
        }
        if let Some(name) = self.dns_name {
            let name = GeneralName::DnsName(Ia5String::new(name)?);
            e.push(SubjectAltName(vec![name]).to_extension(subject, &e)?);
        }
        if let Some(purpose) = self.purpose {
            e.push(ExtendedKeyUsage(vec![purpose]).to_extension(subject, &e)?);
        }
        if self.critical_policies {
            let policies = CertificatePolicies(vec![PolicyInformation {
                policy_identifier: ANY_POLICY,
                policy_qualifiers: None,
            }]);
            let mut policies = policies.to_extension(subject, &e)?;
            policies.critical = true;
            e.push(policies);
        }
        Ok(e)
    }
}

fn spki_of(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
    let der = key.verifying_key().to_public_key_der().unwrap();
    SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).unwrap()
}

fn valid_now() -> Validity {
    Validity::from_now(30 * DAY).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn issue(
    issuer: &str,
    issuer_key: &SigningKey,
    subject: &str,
    spki: SubjectPublicKeyInfoOwned,
    serial: u32,
    validity: Validity,
    ca: bool,
    dns_name: Option<&'static str>,
    purpose: Option<ObjectIdentifier>,
) -> Certificate {
    let profile = Profile {
        issuer: Name::from_str(issuer).unwrap(),
        subject: Name::from_str(subject).unwrap(),
        ca,
        dns_name,
        purpose,
        key_usage: Some(KeyUsages::DigitalSignature),
        critical_policies: false,
    };
    CertificateBuilder::new(profile, SerialNumber::from(serial), validity, spki)
        .unwrap()
        .build::<_, DerSignature>(issuer_key)
        .unwrap()
}

/// A root and an intermediate, each with its key.
struct Hierarchy {
    root: Certificate,
    root_key: SigningKey,
    ca: Certificate,
    ca_key: SigningKey,
}

/// An end entity as rustls takes it: its chain, ending with the intermediate, and its key.
struct EndEntity {
    cert: Certificate,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Hierarchy {
    fn new(name: &str) -> Self {
        let root_key = SigningKey::generate();
        let ca_key = SigningKey::generate();
        let (root_name, ca_name) = (format!("CN={name} Root"), format!("CN={name} CA"));
        let root = issue(
            &root_name,
            &root_key,
            &root_name,
            spki_of(&root_key),
            1,
            valid_now(),
            true,
            None,
            None,
        );
        let ca = issue(
            &root_name,
            &root_key,
            &ca_name,
            spki_of(&ca_key),
            2,
            valid_now(),
            true,
            None,
            None,
        );
        Self {
            root,
            root_key,
            ca,
            ca_key,
        }
    }

    fn end_entity_with(
        &self,
        serial: u32,
        spki: SubjectPublicKeyInfoOwned,
        key: Vec<u8>,
        validity: Validity,
        dns_name: Option<&'static str>,
        purpose: ObjectIdentifier,
    ) -> EndEntity {
        let issuer = self.ca.tbs_certificate().subject().to_string();
        let subject = format!("CN=End Entity {serial}");
        let cert = issue(
            &issuer,
            &self.ca_key,
            &subject,
            spki,
            serial,
            validity,
            false,
            dns_name,
            Some(purpose),
        );
        let chain = vec![
            CertificateDer::from(cert.to_der().unwrap()),
            CertificateDer::from(self.ca.to_der().unwrap()),
        ];
        EndEntity {
            cert,
            chain,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        }
    }

    /// An end entity with a P-256 key.
    fn end_entity(
        &self,
        serial: u32,
        validity: Validity,
        dns_name: Option<&'static str>,
        purpose: ObjectIdentifier,
    ) -> EndEntity {
        let key = SigningKey::generate();
        let pkcs8 = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        self.end_entity_with(serial, spki_of(&key), pkcs8, validity, dns_name, purpose)
    }

    fn server(&self) -> EndEntity {
        self.end_entity(10, valid_now(), Some("localhost"), ID_KP_SERVER_AUTH)
    }

    /// A server for `localhost` with a P-256 key, whose profile `change` has altered.
    fn server_with(&self, change: impl FnOnce(&mut Profile)) -> EndEntity {
        let key = SigningKey::generate();
        let mut profile = Profile {
            issuer: self.ca.tbs_certificate().subject().clone(),
            subject: Name::from_str("CN=End Entity 30").unwrap(),
            ca: false,
            dns_name: Some("localhost"),
            purpose: Some(ID_KP_SERVER_AUTH),
            key_usage: Some(KeyUsages::DigitalSignature),
            critical_policies: false,
        };
        change(&mut profile);
        let serial = SerialNumber::from(30u32);
        let cert = CertificateBuilder::new(profile, serial, valid_now(), spki_of(&key))
            .unwrap()
            .build::<_, DerSignature>(&self.ca_key)
            .unwrap();
        let chain = vec![
            CertificateDer::from(cert.to_der().unwrap()),
            CertificateDer::from(self.ca.to_der().unwrap()),
        ];
        let key = key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        EndEntity {
            cert,
            chain,
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        }
    }

    fn client(&self) -> EndEntity {
        self.end_entity(20, valid_now(), None, ID_KP_CLIENT_AUTH)
    }

    /// An environment that trusts the root and holds no intermediate.
    fn environment(&self) -> Arc<PkiEnvironment> {
        let pe = environment_from_trust_anchors([self.root.to_der().unwrap()]).unwrap();
        Arc::new(pe)
    }

    /// The root's CRL, revoking nothing, and the intermediate's, revoking `revoked`.
    fn crls(&self, revoked: &[u32]) -> Vec<Vec<u8>> {
        let next = Some(Time::try_from(SystemTime::now() + 7 * DAY).unwrap());
        let root_crl = CrlBuilder::<Rfc5280>::new(&self.root, CrlNumber::try_from(1u8).unwrap())
            .unwrap()
            .with_next_update(next)
            .build::<_, DerSignature>(&self.root_key)
            .unwrap();
        let revoked = revoked.iter().map(|serial| RevokedCert {
            serial_number: SerialNumber::from(*serial),
            revocation_date: Time::try_from(SystemTime::now() - DAY).unwrap(),
            crl_entry_extensions: None,
        });
        let ca_crl = CrlBuilder::<Rfc5280>::new(&self.ca, CrlNumber::try_from(1u8).unwrap())
            .unwrap()
            .with_next_update(next)
            .with_certificates(revoked)
            .build::<_, DerSignature>(&self.ca_key)
            .unwrap();
        vec![root_crl.to_der().unwrap(), ca_crl.to_der().unwrap()]
    }

    /// An OCSP response from the intermediate saying `cert` is good.
    fn ocsp_good(&self, cert: &Certificate) -> Vec<u8> {
        let now = OcspGeneralizedTime::try_from(SystemTime::now()).unwrap();
        let later = OcspGeneralizedTime::try_from(SystemTime::now() + DAY).unwrap();
        let cert_id = CertId::from_cert::<sha1::Sha1>(&self.ca, cert).unwrap();
        let single = SingleResponse::new(cert_id, CertStatus::good(), now).with_next_update(later);
        let mut signer = self.ca_key.clone();
        OcspResponseBuilder::new(self.ca.tbs_certificate().subject().clone())
            .with_single_response(single)
            .sign::<_, DerSignature>(&mut signer, None, now)
            .unwrap()
            .to_der()
            .unwrap()
    }
}

fn offline() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::default();
    settings.set_check_revocation_status(false);
    settings
}

// ring is enough for these handshakes; the verifiers under test use none of it.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_config(
    version: &'static SupportedProtocolVersion,
    verifier: Arc<dyn ServerCertVerifier>,
    identity: Option<&EndEntity>,
) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    Arc::new(match identity {
        Some(e) => builder
            .with_client_auth_cert(e.chain.clone(), e.key.clone_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    })
}

fn server_config(
    version: &'static SupportedProtocolVersion,
    identity: &EndEntity,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    ocsp: Vec<u8>,
) -> Arc<ServerConfig> {
    let builder = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap();
    let builder = match verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    Arc::new(
        builder
            .with_single_cert_with_ocsp(identity.chain.clone(), identity.key.clone_key(), ocsp)
            .unwrap(),
    )
}

/// Runs the handshake to its end, in memory. The error is the first either side reports.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: &'static str,
) -> Result<(), rustls::Error> {
    let mut client = ClientConnection::new(client, ServerName::try_from(name).unwrap())?;
    let mut server = ServerConnection::new(server)?;
    for _ in 0..20 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        let mut to_server = vec![];
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        let mut unread = &to_server[..];
        while !unread.is_empty() {
            server.read_tls(&mut unread).unwrap();
            server.process_new_packets()?;
        }
        let mut to_client = vec![];
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        let mut unread = &to_client[..];
        while !unread.is_empty() {
            client.read_tls(&mut unread).unwrap();
            client.process_new_packets()?;
        }
    }
    panic!("the handshake did not finish");
}

/// A handshake in which only the server is authenticated, by `verifier`.
fn connect(
    version: &'static SupportedProtocolVersion,
    verifier: CertvalServerVerifier,
    server: &EndEntity,
    ocsp: Vec<u8>,
    name: &'static str,
) -> Result<(), rustls::Error> {
    handshake(
        client_config(version, Arc::new(verifier), None),
        server_config(version, server, None, ocsp),
        name,
    )
}

fn refused(result: Result<(), rustls::Error>) -> CertificateError {
    match result {
        Err(rustls::Error::InvalidCertificate(e)) => e,
        other => panic!("expected a certificate error, got {other:?}"),
    }
}

/// The certval status carried in a refusal that rustls has no kind for.
fn certval_status(e: CertificateError) -> certval::Error {
    match e {
        CertificateError::Other(other) => match other.0.downcast_ref::<Error>() {
            Some(Error::Certval(e)) => *e,
            _ => panic!("expected a certval error, got {other:?}"),
        },
        other => panic!("expected a certval error, got {other:?}"),
    }
}

/// Has `verifier` check `chain` as a server's for `localhost`, with no handshake.
fn verify_server(
    verifier: &CertvalServerVerifier,
    chain: &[CertificateDer<'static>],
) -> Result<(), rustls::Error> {
    verifier
        .verify_server_cert(
            &chain[0],
            &chain[1..],
            &ServerName::try_from("localhost").unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
}

const VERSIONS: [&SupportedProtocolVersion; 2] = [&rustls::version::TLS13, &rustls::version::TLS12];

#[test]
fn server_with_ec_key_is_accepted() {
    let pki = Hierarchy::new("EC");
    let server = pki.server();
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        connect(version, verifier, &server, vec![], "localhost").unwrap();
    }
}

#[test]
fn server_with_rsa_key_is_accepted() {
    let pki = Hierarchy::new("RSA");
    let key = rsa::PrivateKey::from_pkcs8_der(RSA_KEY).unwrap();
    let spki = rsa::pkcs8::EncodePublicKey::to_public_key_der(&key.to_public_key()).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap();
    let server = pki.end_entity_with(
        11,
        spki,
        RSA_KEY.to_vec(),
        valid_now(),
        Some("localhost"),
        ID_KP_SERVER_AUTH,
    );
    use rustls::SignatureScheme as S;
    // RSASSA-PSS under both versions, then PKCS #1 v1.5, which only TLS 1.2 permits.
    let offers = [
        (&rustls::version::TLS13, vec![S::RSA_PSS_SHA256]),
        (&rustls::version::TLS12, vec![S::RSA_PSS_SHA384]),
        (&rustls::version::TLS12, vec![S::RSA_PKCS1_SHA256]),
    ];
    for (version, schemes) in offers {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline())
            .with_signature_schemes(schemes);
        connect(version, verifier, &server, vec![], "localhost").unwrap();
    }
}

/// Presents one end entity's chain and signs with whatever key it was given.
#[derive(Debug)]
struct Resolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[test]
fn server_signing_with_another_key_is_refused() {
    let pki = Hierarchy::new("Key");
    let server = pki.server();
    let other_key = provider()
        .key_provider
        .load_private_key(pki.client().key)
        .unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(
        server.chain.clone(),
        other_key,
    ));
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(certified.clone())));
        let result = handshake(
            client_config(version, Arc::new(verifier), None),
            Arc::new(server_config),
            "localhost",
        );
        assert_eq!(refused(result), CertificateError::BadSignature);
    }
}

#[test]
fn server_with_critical_certificate_policies_is_accepted() {
    let pki = Hierarchy::new("Policies");
    let server = pki.server_with(|profile| profile.critical_policies = true);
    let key = provider()
        .key_provider
        .load_private_key(server.key)
        .unwrap();
    // `with_single_cert` refuses the certificate: it reads it with webpki, which does not process
    // certificate policies.
    let certified = Arc::new(rustls::sign::CertifiedKey::new(server.chain, key));
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let server_config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(certified.clone())));
        handshake(
            client_config(version, Arc::new(verifier), None),
            Arc::new(server_config),
            "localhost",
        )
        .unwrap();
    }
}

#[test]
fn server_signing_with_a_scheme_not_offered_is_refused() {
    let pki = Hierarchy::new("Scheme");
    let server = pki.server();
    // The server's key is P-256; only P-384 is offered, so the two have no scheme in common.
    let verifier = CertvalServerVerifier::new(pki.environment(), offline())
        .with_signature_schemes(vec![rustls::SignatureScheme::ECDSA_NISTP384_SHA384]);
    let result = connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    );
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn server_under_another_name_is_refused() {
    let pki = Hierarchy::new("Name");
    let server = pki.server();
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let e = refused(connect(version, verifier, &server, vec![], "example.com"));
        assert_eq!(e, CertificateError::NotValidForName);
    }
}

#[test]
fn server_from_an_untrusted_hierarchy_is_refused() {
    let (pki, other) = (Hierarchy::new("Trusted"), Hierarchy::new("Other"));
    let server = other.server();
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn server_without_its_intermediate_is_refused() {
    let pki = Hierarchy::new("Short");
    let mut server = pki.server();
    server.chain.truncate(1);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn server_whose_issuer_has_the_right_name_and_another_key_is_refused() {
    // Two hierarchies with the same names and different keys.
    let (pki, other) = (Hierarchy::new("Twin"), Hierarchy::new("Twin"));
    let mut server = other.server();
    server.chain[1] = CertificateDer::from(pki.ca.to_der().unwrap());
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::BadSignature);
}

#[test]
fn issuer_is_found_among_several_with_its_name() {
    let (pki, other) = (Hierarchy::new("Twin"), Hierarchy::new("Twin"));
    let mut server = pki.server();
    let other_ca = CertificateDer::from(other.ca.to_der().unwrap());
    server.chain.insert(1, other_ca);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    )
    .unwrap();
}

#[test]
fn a_root_given_a_new_key_under_its_name_is_reached_through_its_rollover_certificate() {
    let pki = Hierarchy::new("Rollover");
    let root_name = pki.root.tbs_certificate().subject().to_string();
    let ca_name = pki.ca.tbs_certificate().subject().to_string();
    // The root's new key, certified by its old one, which alone is trusted: subject and issuer are
    // both the root's name.
    let new_root_key = SigningKey::generate();
    let rollover = issue(
        &root_name,
        &pki.root_key,
        &root_name,
        spki_of(&new_root_key),
        3,
        valid_now(),
        true,
        None,
        None,
    );
    let ca_key = SigningKey::generate();
    let ca = issue(
        &root_name,
        &new_root_key,
        &ca_name,
        spki_of(&ca_key),
        4,
        valid_now(),
        true,
        None,
        None,
    );
    let server = issue(
        &ca_name,
        &ca_key,
        "CN=Server",
        spki_of(&SigningKey::generate()),
        5,
        valid_now(),
        false,
        Some("localhost"),
        Some(ID_KP_SERVER_AUTH),
    );
    let der = |cert: &Certificate| CertificateDer::from(cert.to_der().unwrap());
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    verify_server(&verifier, &[der(&server), der(&ca), der(&rollover)]).unwrap();

    // Without the rollover certificate nothing joins the new key to the trusted one.
    let refused = verify_server(&verifier, &[der(&server), der(&ca)]);
    assert!(refused.is_err(), "{refused:?}");
}

/// Adds to `pe` a count of the signatures it is asked to verify, leaving each to certval's software.
fn count_verifications(pe: Arc<PkiEnvironment>) -> (PkiEnvironment, Arc<AtomicUsize>) {
    let verifications = Arc::new(AtomicUsize::new(0));
    let counter = verifications.clone();
    let mut pe = Arc::into_inner(pe).unwrap();
    // Both are put back below; left in place, the path validator would be there twice, and a path
    // that fails would be validated twice.
    pe.clear_validate_path_callbacks();
    pe.clear_verify_signature_message_callbacks();
    pe.add_verify_signature_message_callback(
        move |_: &PkiEnvironment,
              _: &[u8],
              _: &BitString,
              _: &AlgorithmIdentifierOwned,
              _: &SubjectPublicKeyInfoOwned|
              -> certval::Result<()> {
            counter.fetch_add(1, Ordering::Relaxed);
            Err(certval::Error::Unrecognized)
        },
    );
    pe.populate_5280_pki_environment();
    (pe, verifications)
}

#[test]
fn each_certificate_signature_is_verified_once() {
    let pki = Hierarchy::new("Once");
    let mut server = pki.server();
    // The intermediate sent once, then twice.
    for _ in 0..2 {
        let (pe, verifications) = count_verifications(pki.environment());
        let verifier = CertvalServerVerifier::new(Arc::new(pe), offline());
        verifier
            .verify_server_cert(
                &server.chain[0],
                &server.chain[1..],
                &ServerName::try_from("localhost").unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap();
        // The end entity's and the intermediate's.
        assert_eq!(verifications.load(Ordering::Relaxed), 2);
        server.chain.push(server.chain[1].clone());
    }
}

#[test]
fn a_peer_cannot_spend_more_than_the_signature_budget() {
    let pki = Hierarchy::new("Budget");
    let root_name = pki.root.tbs_certificate().subject().to_string();
    // An end entity under a made-up CA, sent with certificates that all bear that CA's name and
    // key and name the trusted root as issuer: each is an issuer to try, and none is the root's.
    let key = SigningKey::generate();
    let end_entity = issue(
        "CN=Made Up CA",
        &key,
        "CN=End Entity",
        spki_of(&key),
        50,
        valid_now(),
        false,
        Some("localhost"),
        Some(ID_KP_SERVER_AUTH),
    );
    let mut chain = vec![CertificateDer::from(end_entity.to_der().unwrap())];
    for serial in 0..170 {
        let fake = issue(
            &root_name,
            &key,
            "CN=Made Up CA",
            spki_of(&key),
            100 + serial,
            valid_now(),
            true,
            None,
            None,
        );
        chain.push(CertificateDer::from(fake.to_der().unwrap()));
    }
    // 65 certificates in all: each made-up CA is tried as the end entity's issuer, within the
    // budget, and none leads to the root, whose key identifier is not the one they name.
    let (pe, verifications) = count_verifications(pki.environment());
    let verifier = CertvalServerVerifier::new(Arc::new(pe), offline());
    let e = refused(verify_server(&verifier, &chain[..65]));
    assert_eq!(e, CertificateError::UnknownIssuer);
    assert_eq!(verifications.load(Ordering::Relaxed), 64);

    // All 171, which is about what one handshake message holds: the budget is spent first.
    let (pe, verifications) = count_verifications(pki.environment());
    let verifier = CertvalServerVerifier::new(Arc::new(pe), offline());
    let e = refused(verify_server(&verifier, &chain));
    assert_eq!(
        certval_status(e),
        certval::Error::PathValidation(PathValidationStatus::ProcessingLimitExceeded)
    );
    assert_eq!(
        verifications.load(Ordering::Relaxed),
        certval_rustls::DEFAULT_SIGNATURE_BUDGET
    );
}

#[test]
fn the_signature_budget_is_the_verifiers_to_set() {
    let pki = Hierarchy::new("Set Budget");
    let server = pki.server();
    // The end entity's signature and the intermediate's.
    let verifier =
        CertvalServerVerifier::new(pki.environment(), offline()).with_signature_budget(2);
    verify_server(&verifier, &server.chain).unwrap();
    let verifier =
        CertvalServerVerifier::new(pki.environment(), offline()).with_signature_budget(1);
    let e = refused(verify_server(&verifier, &server.chain));
    assert_eq!(
        certval_status(e),
        certval::Error::PathValidation(PathValidationStatus::ProcessingLimitExceeded)
    );

    let client = pki.client();
    let verifier = CertvalClientVerifier::new(pki.environment(), offline())
        .unwrap()
        .with_signature_budget(1);
    let e = verifier
        .verify_client_cert(&client.chain[0], &client.chain[1..], UnixTime::now())
        .unwrap_err();
    assert_eq!(
        certval_status(refused(Err(e))),
        certval::Error::PathValidation(PathValidationStatus::ProcessingLimitExceeded)
    );
}

#[test]
fn an_intermediate_both_sent_and_in_the_environment_is_one_issuer() {
    let pki = Hierarchy::new("Both");
    let server = pki.server();
    let (mut pe, verifications) = count_verifications(pki.environment());
    let settings = CertificationPathSettings::default();
    let mut source = CertSource::new();
    source.push(CertFile {
        filename: "intermediate".to_string(),
        bytes: pki.ca.to_der().unwrap(),
    });
    source.initialize(&settings).unwrap();
    source.find_all_partial_paths(&pe, &settings);
    pe.set_certificate_source(source);
    verifications.store(0, Ordering::Relaxed);

    // With no revocation data every path fails once its signatures have verified, so each path
    // there is gets tried.
    let e = CertvalServerVerifier::new(Arc::new(pe), settings)
        .verify_server_cert(
            &server.chain[0],
            &server.chain[1..],
            &ServerName::try_from("localhost").unwrap(),
            &[],
            UnixTime::now(),
        )
        .unwrap_err();
    assert_eq!(refused(Err(e)), CertificateError::UnknownRevocationStatus);
    // Two for the path from the environment alone, and two for the one path prepared with what the
    // server sent.
    assert_eq!(verifications.load(Ordering::Relaxed), 4);
}

#[test]
fn expired_server_is_refused() {
    let pki = Hierarchy::new("Expired");
    let validity = Validity::new(
        Time::try_from(SystemTime::now() - 3 * DAY).unwrap(),
        Time::try_from(SystemTime::now() - DAY).unwrap(),
    );
    let server = pki.end_entity(12, validity, Some("localhost"), ID_KP_SERVER_AUTH);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::Expired);
}

#[test]
fn server_key_usage_when_present_must_allow_signatures() {
    let pki = Hierarchy::new("Usage");
    let encipherment = pki.server_with(|p| p.key_usage = Some(KeyUsages::KeyEncipherment));
    let unrestricted = pki.server_with(|p| p.key_usage = None);
    for version in VERSIONS {
        let verifier = || CertvalServerVerifier::new(pki.environment(), offline());
        let e = refused(connect(
            version,
            verifier(),
            &encipherment,
            vec![],
            "localhost",
        ));
        assert_eq!(e, CertificateError::InvalidPurpose);
        connect(version, verifier(), &unrestricted, vec![], "localhost").unwrap();
    }
}

#[test]
fn server_with_a_client_certificate_is_refused() {
    let pki = Hierarchy::new("Purpose");
    let server = pki.end_entity(13, valid_now(), Some("localhost"), ID_KP_CLIENT_AUTH);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::InvalidPurpose);
}

#[test]
fn server_without_extended_key_usage_is_refused() {
    let pki = Hierarchy::new("No Purpose");
    let server = pki.server_with(|profile| profile.purpose = None);
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let e = refused(connect(version, verifier, &server, vec![], "localhost"));
        assert_eq!(e, CertificateError::InvalidPurpose);
    }
}

#[test]
fn ca_certificate_as_server_is_refused() {
    let pki = Hierarchy::new("CA As Server");
    let server = pki.server_with(|profile| profile.ca = true);
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let e = refused(connect(version, verifier, &server, vec![], "localhost"));
        assert_eq!(
            certval_status(e),
            certval::Error::PathValidation(PathValidationStatus::InvalidBasicConstraints)
        );
    }
}

#[test]
fn server_that_is_a_trust_anchor_is_accepted_as_it_is() {
    // Self-signed, a CA's certificate and without extended key usage.
    let key = SigningKey::generate();
    let name = "CN=Its Own Anchor";
    let cert = issue(
        name,
        &key,
        name,
        spki_of(&key),
        1,
        valid_now(),
        true,
        Some("localhost"),
        None,
    );
    let der = cert.to_der().unwrap();
    let server = EndEntity {
        cert,
        chain: vec![CertificateDer::from(der.clone())],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        )),
    };
    for settings in [offline(), CertificationPathSettings::default()] {
        let pe = environment_from_trust_anchors([der.clone()]).unwrap();
        let verifier = CertvalServerVerifier::new(Arc::new(pe), settings);
        let tls13 = &rustls::version::TLS13;
        connect(tls13, verifier, &server, vec![], "localhost").unwrap();
    }
}

#[test]
fn server_with_a_short_rsa_key_is_refused() {
    let pki = Hierarchy::new("Short Key");
    let key = rsa::PrivateKey::from_pkcs8_der(SHORT_RSA_KEY).unwrap();
    let spki = rsa::pkcs8::EncodePublicKey::to_public_key_der(&key.to_public_key()).unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap();
    let server = pki.end_entity_with(
        14,
        spki,
        SHORT_RSA_KEY.to_vec(),
        valid_now(),
        Some("localhost"),
        ID_KP_SERVER_AUTH,
    );
    // No handshake: ring does not sign with a key this short.
    let verifier = CertvalServerVerifier::new(pki.environment(), offline());
    let e = refused(verify_server(&verifier, &server.chain));
    assert_eq!(
        certval_status(e),
        certval::Error::PathValidation(PathValidationStatus::InsufficientKeySize)
    );

    // The minimum is the settings'.
    let mut lenient = offline();
    lenient.set_min_rsa_modulus_bits(1024);
    let verifier = CertvalServerVerifier::new(pki.environment(), lenient);
    verify_server(&verifier, &server.chain).unwrap();
}

#[test]
fn client_without_extended_key_usage_or_with_a_ca_certificate_is_refused() {
    let pki = Hierarchy::new("Client Rules");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let run = |client: &EndEntity| {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
        handshake(
            client_config(tls13, Arc::new(server_verifier), Some(client)),
            server_config(tls13, &server, Some(Arc::new(verifier)), vec![]),
            "localhost",
        )
    };

    let no_purpose = pki.server_with(|profile| profile.purpose = None);
    assert_eq!(refused(run(&no_purpose)), CertificateError::InvalidPurpose);

    let ca = pki.server_with(|profile| {
        profile.ca = true;
        profile.purpose = Some(ID_KP_CLIENT_AUTH);
    });
    assert_eq!(
        certval_status(refused(run(&ca))),
        certval::Error::PathValidation(PathValidationStatus::InvalidBasicConstraints)
    );
}

#[test]
fn revocation_is_checked_with_what_is_at_hand() {
    let pki = Hierarchy::new("Revocation");
    let server = pki.server();
    let checking = CertificationPathSettings::default();
    let verifier = || CertvalServerVerifier::new(pki.environment(), checking.clone());
    let tls13 = &rustls::version::TLS13;

    // Nothing at hand: the status cannot be determined.
    let e = refused(connect(tls13, verifier(), &server, vec![], "localhost"));
    assert_eq!(e, CertificateError::UnknownRevocationStatus);

    // CRLs for both certificates.
    let crls = pki.crls(&[]);
    connect(
        tls13,
        verifier().with_crls(crls.clone()),
        &server,
        vec![],
        "localhost",
    )
    .unwrap();

    // The root's CRL for the intermediate and a stapled OCSP response for the server.
    let root_crl = vec![crls[0].clone()];
    let ocsp = pki.ocsp_good(&server.cert);
    connect(
        tls13,
        verifier().with_crls(root_crl.clone()),
        &server,
        ocsp,
        "localhost",
    )
    .unwrap();

    // The same without the stapled response.
    let e = refused(connect(
        tls13,
        verifier().with_crls(root_crl),
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::UnknownRevocationStatus);

    // The intermediate's CRL lists the server's certificate.
    let revoking = pki.crls(&[10]);
    let e = refused(connect(
        tls13,
        verifier().with_crls(revoking),
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::Revoked);
}

/// A client verifier over `pki`'s root as trust anchor and `intermediates` as the environment's own.
fn client_verifier_holding(
    pki: &Hierarchy,
    intermediates: &[&Certificate],
) -> CertvalClientVerifier {
    let mut pe = Arc::into_inner(pki.environment()).unwrap();
    let settings = CertificationPathSettings::default();
    let mut source = CertSource::new();
    for (i, intermediate) in intermediates.iter().enumerate() {
        source.push(CertFile {
            filename: format!("intermediate {i}"),
            bytes: intermediate.to_der().unwrap(),
        });
    }
    source.initialize(&settings).unwrap();
    pe.set_certificate_source(source);
    CertvalClientVerifier::new(Arc::new(pe), offline()).unwrap()
}

#[test]
fn clients_are_hinted_the_cas_that_issue_their_certificates() {
    let pki = Hierarchy::new("Hints");
    let ca_name = pki.ca.tbs_certificate().subject().to_string();
    let issuing_ca = |serial: u32| {
        issue(
            &ca_name,
            &pki.ca_key,
            &format!("CN=Hints Issuing CA {serial}"),
            spki_of(&SigningKey::generate()),
            serial,
            valid_now(),
            true,
            None,
            None,
        )
    };
    let subject = |cert: &Certificate| cert.tbs_certificate().subject().to_der().unwrap();
    // The names a verifier hints, each as its encoding.
    let hinted = |verifier: &CertvalClientVerifier| -> Vec<Vec<u8>> {
        let names = verifier.root_hint_subjects().iter();
        names.map(|name| name.as_ref().to_vec()).collect()
    };

    // With trust anchors alone there is no such CA to name: a trust anchor is never named.
    let verifier = client_verifier_holding(&pki, &[]);
    assert!(verifier.root_hint_subjects().is_empty());

    // The CA under the root is the lowest the environment holds.
    let verifier = client_verifier_holding(&pki, &[&pki.ca]);
    assert_eq!(hinted(&verifier), [subject(&pki.ca)]);

    // Unless the application would have none sent, or others.
    let verifier = verifier.with_root_hint_subjects(vec![]);
    assert!(verifier.root_hint_subjects().is_empty());
    let other = DistinguishedName::from(subject(&pki.root));
    let verifier = verifier.with_root_hint_subjects(vec![other]);
    assert_eq!(hinted(&verifier), [subject(&pki.root)]);

    // With CAs beneath it, they are named and it is not.
    let issuing_cas: Vec<Certificate> = (0..51).map(|i| issuing_ca(200 + i)).collect();
    let mut held: Vec<&Certificate> = vec![&pki.ca];
    held.extend(&issuing_cas[..50]);
    let verifier = client_verifier_holding(&pki, &held);
    let mut expected: Vec<Vec<u8>> = issuing_cas[..50].iter().map(subject).collect();
    expected.sort();
    assert_eq!(hinted(&verifier), expected);

    // More than 50 is no help to a client, and none are named.
    held.push(&issuing_cas[50]);
    let verifier = client_verifier_holding(&pki, &held);
    assert!(verifier.root_hint_subjects().is_empty());
}

#[test]
fn client_certificate_is_accepted() {
    let pki = Hierarchy::new("Mutual");
    let (server, client) = (pki.server(), pki.client());
    for version in VERSIONS {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline());
        let client_verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
        handshake(
            client_config(version, Arc::new(server_verifier), Some(&client)),
            server_config(version, &server, Some(Arc::new(client_verifier)), vec![]),
            "localhost",
        )
        .unwrap();
    }
}

#[test]
fn client_certificate_is_required_unless_allowed_otherwise() {
    let pki = Hierarchy::new("Required");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let run = |verifier: CertvalClientVerifier| {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline());
        handshake(
            client_config(tls13, Arc::new(server_verifier), None),
            server_config(tls13, &server, Some(Arc::new(verifier)), vec![]),
            "localhost",
        )
    };
    let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
    assert_eq!(
        run(verifier.clone()),
        Err(rustls::Error::NoCertificatesPresented)
    );
    run(verifier.allow_unauthenticated()).unwrap();
}

#[test]
fn client_with_a_server_certificate_or_a_revoked_one_is_refused() {
    let pki = Hierarchy::new("Client");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let run = |verifier: CertvalClientVerifier, client: &EndEntity| {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline());
        handshake(
            client_config(tls13, Arc::new(server_verifier), Some(client)),
            server_config(tls13, &server, Some(Arc::new(verifier)), vec![]),
            "localhost",
        )
    };

    let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
    assert_eq!(
        refused(run(verifier, &server)),
        CertificateError::InvalidPurpose
    );

    let client = pki.client();
    let checking =
        CertvalClientVerifier::new(pki.environment(), CertificationPathSettings::default())
            .unwrap();
    run(checking.clone().with_crls(pki.crls(&[])), &client).unwrap();
    let e = refused(run(checking.with_crls(pki.crls(&[20])), &client));
    assert_eq!(e, CertificateError::Revoked);
}

#[test]
fn client_verifier_needs_a_trust_anchor() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let e = CertvalClientVerifier::new(Arc::new(pe), offline()).unwrap_err();
    assert_eq!(e, certval_rustls::Error::NoTrustAnchors);
}

#[test]
fn an_environment_needs_no_certificate_source() {
    let pki = Hierarchy::new("Sourceless");
    let verifier = || {
        let mut anchors = TaSource::new();
        anchors.push(CertFile {
            filename: "root".to_string(),
            bytes: pki.root.to_der().unwrap(),
        });
        anchors.initialize().unwrap();
        let mut pe = PkiEnvironment::default();
        pe.populate_5280_pki_environment();
        pe.add_trust_anchor_source(Box::new(anchors));
        CertvalServerVerifier::new(Arc::new(pe), offline())
    };
    let tls13 = &rustls::version::TLS13;
    connect(tls13, verifier(), &pki.server(), vec![], "localhost").unwrap();

    let untrusted = Hierarchy::new("Other").server();
    let e = refused(connect(tls13, verifier(), &untrusted, vec![], "localhost"));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn an_environment_is_made_only_from_trust_anchors_that_decode() {
    let root = Hierarchy::new("Anchors").root.to_der().unwrap();
    let truncated = root[..root.len() - 1].to_vec();
    assert!(matches!(
        environment_from_trust_anchors([root, truncated]),
        Err(Error::Certval(_))
    ));
    assert!(matches!(
        environment_from_trust_anchors([[0u8; 0]; 0]),
        Err(Error::NoTrustAnchors)
    ));
}
