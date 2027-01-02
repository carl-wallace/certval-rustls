//! Handshakes between a rustls client and a rustls server, in memory, with certval verifying the
//! server's certificate, the client's, or both. The hierarchy is made afresh for each test: a
//! root, which the environment trusts, an intermediate, which only the peer sends, and end
//! entities.

use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DistinguishedName, ServerConfig,
    ServerConnection, SignatureScheme, SupportedProtocolVersion,
};

use const_oid::db::rfc5280::{
    ANY_EXTENDED_KEY_USAGE, ANY_POLICY, ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH,
};
use der::asn1::{BitString, Ia5String, ObjectIdentifier};
use der::{Decode, Encode};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha384};
use spki::{
    AlgorithmIdentifierOwned, EncodePublicKey, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder, CrlBuilder};
use x509_cert::certificate::Rfc5280;
use x509_cert::crl::RevokedCert;
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, CertificatePolicies, CrlNumber, ExtendedKeyUsage,
    KeyUsage, KeyUsages, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};
use x509_ocsp::builder::OcspResponseBuilder;
use x509_ocsp::{CertId, CertStatus, OcspGeneralizedTime, RevokedInfo, SingleResponse};

use certval::{
    CertFile, CertSource, CertVector, CertificationPathSettings, PathValidationStatus,
    PkiEnvironment, RevocationSource, TaSource,
};
use certval_rustls::{
    environment_from_trust_anchors, set_revocation_checking, CertvalClientVerifier,
    CertvalServerVerifier, Error, RevocationChecking,
};

const DAY: Duration = Duration::from_secs(86400);

/// An environment that trusts `trust_anchors` and has nothing registered on it for revocation, for
/// a test that brings settings of its own.
fn plain_environment<I>(trust_anchors: I) -> PkiEnvironment
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let (pe, _) =
        environment_from_trust_anchors(trust_anchors, RevocationChecking::Off, &[], None).unwrap();
    pe
}

/// A throwaway RSA key, for an end entity whose handshake signature is RSA.
#[cfg(feature = "rsa")]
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
        Arc::new(plain_environment([self.root.to_der().unwrap()]))
    }

    /// An environment and settings that check revocation as `revocation` says, with `crls` and
    /// no cache of statuses.
    fn checking(
        &self,
        revocation: RevocationChecking,
        crls: &[Vec<u8>],
    ) -> (Arc<PkiEnvironment>, CertificationPathSettings) {
        let root = [self.root.to_der().unwrap()];
        let (pe, settings) = environment_from_trust_anchors(root, revocation, crls, None).unwrap();
        (Arc::new(pe), settings)
    }

    /// As `checking`, with the intermediate in the environment too.
    fn checking_with_intermediate(
        &self,
        revocation: RevocationChecking,
        crls: &[Vec<u8>],
    ) -> (Arc<PkiEnvironment>, CertificationPathSettings) {
        let root = [self.root.to_der().unwrap()];
        let (mut pe, settings) =
            environment_from_trust_anchors(root, revocation, crls, None).unwrap();
        let mut source = CertSource::new();
        source.push(CertFile {
            filename: "intermediate".to_string(),
            bytes: self.ca.to_der().unwrap(),
        });
        source.initialize(&settings).unwrap();
        source.find_all_partial_paths(&pe, &settings);
        pe.set_certificate_source(source);
        (Arc::new(pe), settings)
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
        self.ocsp(cert, CertStatus::good())
    }

    /// An OCSP response from the intermediate saying `cert` is revoked.
    fn ocsp_revoked(&self, cert: &Certificate) -> Vec<u8> {
        let revocation_time = OcspGeneralizedTime::try_from(SystemTime::now()).unwrap();
        let revoked = RevokedInfo {
            revocation_time,
            revocation_reason: None,
        };
        self.ocsp(cert, CertStatus::revoked(revoked))
    }

    /// An OCSP response from the intermediate giving `status` for `cert`.
    fn ocsp(&self, cert: &Certificate, status: CertStatus) -> Vec<u8> {
        let now = OcspGeneralizedTime::try_from(SystemTime::now()).unwrap();
        let later = OcspGeneralizedTime::try_from(SystemTime::now() + DAY).unwrap();
        let cert_id = CertId::from_cert::<sha1::Sha1>(&self.ca, cert).unwrap();
        let single = SingleResponse::new(cert_id, status, now).with_next_update(later);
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

fn rejected(result: Result<(), rustls::Error>) -> CertificateError {
    match result {
        Err(rustls::Error::InvalidCertificate(e)) => e,
        other => panic!("expected a certificate error, got {other:?}"),
    }
}

/// The certval status carried in a rejection that rustls has no kind for.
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
fn a_cas_extended_key_usage_constrains_the_path_only_when_the_settings_say_so() {
    // The intermediate's certificate names client authentication alone.
    let mut pki = Hierarchy::new("CA EKU");
    pki.ca = issue(
        "CN=CA EKU Root",
        &pki.root_key,
        "CN=CA EKU CA",
        spki_of(&pki.ca_key),
        2,
        valid_now(),
        true,
        None,
        Some(ID_KP_CLIENT_AUTH),
    );
    let server = pki.server();
    for version in VERSIONS {
        // RFC 5280 gives that no meaning for the certificates beneath it, nor does certval unless
        // asked.
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        connect(version, verifier, &server, vec![], "localhost").unwrap();

        let mut settings = offline();
        settings.set_extended_key_usage_path(true);
        let verifier = CertvalServerVerifier::new(pki.environment(), settings).unwrap();
        let e = rejected(connect(version, verifier, &server, vec![], "localhost"));
        assert_eq!(e, CertificateError::InvalidPurpose);
    }
}

#[test]
fn server_with_ec_key_is_accepted() {
    let pki = Hierarchy::new("EC");
    let server = pki.server();
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        connect(version, verifier, &server, vec![], "localhost").unwrap();
    }
}

#[cfg(feature = "rsa")]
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
            .unwrap()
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

type SignFn = dyn Fn(&[u8]) -> Vec<u8> + Send + Sync;

/// A handshake signing key that signs with `sign` and calls the result `scheme`, whether or not it
/// is: for an algorithm the rustls provider does not sign with, and for a peer that names a scheme
/// its key does not fit.
#[derive(Clone)]
struct SignsAs {
    scheme: SignatureScheme,
    sign: Arc<SignFn>,
}

impl std::fmt::Debug for SignsAs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SignsAs({:?})", self.scheme)
    }
}

impl rustls::sign::SigningKey for SignsAs {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&self.scheme)
            .then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        // Consulted under TLS 1.2 alone, where these tests use only ECDSA keys.
        rustls::SignatureAlgorithm::ECDSA
    }
}

impl rustls::sign::Signer for SignsAs {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok((self.sign)(message))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// As `connect`, with a server that presents `chain` and signs with `key`.
fn connect_signing_with(
    version: &'static SupportedProtocolVersion,
    verifier: CertvalServerVerifier,
    chain: &[CertificateDer<'static>],
    key: SignsAs,
) -> Result<(), rustls::Error> {
    let certified = rustls::sign::CertifiedKey::new(chain.to_vec(), Arc::new(key));
    let server_config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(Arc::new(certified))));
    handshake(
        client_config(version, Arc::new(verifier), None),
        Arc::new(server_config),
        "localhost",
    )
}

#[cfg(feature = "eddsa")]
#[test]
fn server_with_ed25519_key_is_accepted() {
    let pki = Hierarchy::new("Ed25519");
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let server = pki.end_entity_with(
        12,
        SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap(),
        key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        valid_now(),
        Some("localhost"),
        ID_KP_SERVER_AUTH,
    );
    for version in VERSIONS {
        // The scheme is among those offered by default.
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        connect(version, verifier, &server, vec![], "localhost").unwrap();
    }
}

/// Connects to a server with an ML-DSA key of parameter set `P`, whose handshake signatures are
/// made with that key and then with another.
#[cfg(feature = "pqc")]
fn connect_to_ml_dsa_server<P>(scheme: SignatureScheme)
where
    P: ml_dsa::MlDsaParams + 'static,
    ml_dsa::VerifyingKey<P>: EncodePublicKey,
{
    use ml_dsa::signature::{Keypair, SignatureEncoding, Signer};

    let pki = Hierarchy::new("ML-DSA");
    let key = |seed: u8| ml_dsa::SigningKey::<P>::from_seed(&[seed; 32].into());
    let spki = key(1).verifying_key().to_public_key_der().unwrap();
    let server = pki.end_entity_with(
        13,
        SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap(),
        // The key is held by `SignsAs`: ring does not sign with ML-DSA.
        vec![],
        valid_now(),
        Some("localhost"),
        ID_KP_SERVER_AUTH,
    );
    let connect_signing_with_seed = |seed: u8| {
        let sign = move |message: &[u8]| key(seed).sign(message).to_vec();
        let signs = SignsAs {
            scheme,
            sign: Arc::new(sign),
        };
        // The scheme is among those offered by default.
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        connect_signing_with(&rustls::version::TLS13, verifier, &server.chain, signs)
    };
    connect_signing_with_seed(1).unwrap();
    let e = rejected(connect_signing_with_seed(2));
    assert_eq!(e, CertificateError::BadSignature, "{scheme:?}");
}

#[cfg(feature = "pqc")]
#[test]
fn server_with_ml_dsa_key_is_accepted() {
    connect_to_ml_dsa_server::<ml_dsa::MlDsa44>(SignatureScheme::ML_DSA_44);
    connect_to_ml_dsa_server::<ml_dsa::MlDsa65>(SignatureScheme::ML_DSA_65);
    connect_to_ml_dsa_server::<ml_dsa::MlDsa87>(SignatureScheme::ML_DSA_87);
}

#[test]
fn server_whose_key_does_not_fit_its_signature_scheme_is_rejected() {
    let pki = Hierarchy::new("Fit");
    let server = pki.server();
    let key = SigningKey::from_pkcs8_der(server.key.secret_der()).unwrap();
    // A good ECDSA signature with SHA-384, by a P-256 key.
    let sign = move |message: &[u8]| {
        let signature: DerSignature = key.sign_prehash(&Sha384::digest(message)).unwrap();
        signature.as_bytes().to_vec()
    };
    let sign: Arc<SignFn> = Arc::new(sign);
    let connect_as = |version, scheme| {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline())
            .unwrap()
            .with_signature_schemes(vec![scheme]);
        let sign = sign.clone();
        connect_signing_with(version, verifier, &server.chain, SignsAs { scheme, sign })
    };

    // Under TLS 1.2 `ecdsa_secp384r1_sha384` names a hash and any curve; under TLS 1.3, P-384 too.
    let p384 = SignatureScheme::ECDSA_NISTP384_SHA384;
    connect_as(&rustls::version::TLS12, p384).unwrap();
    for scheme in [
        p384,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::ED25519,
    ] {
        let e = rejected(connect_as(&rustls::version::TLS13, scheme));
        assert!(
            matches!(
                e,
                CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. }
            ),
            "{scheme:?}: {e:?}"
        );
    }
}

#[test]
fn server_signing_with_another_key_is_rejected() {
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
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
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
        assert_eq!(rejected(result), CertificateError::BadSignature);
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
    // `with_single_cert` rejects the certificate: it reads it with webpki, which does not process
    // certificate policies.
    let certified = Arc::new(rustls::sign::CertifiedKey::new(server.chain, key));
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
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
fn server_signing_with_a_scheme_not_offered_is_rejected() {
    let pki = Hierarchy::new("Scheme");
    let server = pki.server();
    // The server's key is P-256; only P-384 is offered, so the two have no scheme in common.
    let verifier = CertvalServerVerifier::new(pki.environment(), offline())
        .unwrap()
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
fn server_under_another_name_is_rejected() {
    let pki = Hierarchy::new("Name");
    let server = pki.server();
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        let e = rejected(connect(version, verifier, &server, vec![], "example.com"));
        assert_eq!(e, CertificateError::NotValidForName);
    }
}

#[test]
fn server_from_an_untrusted_hierarchy_is_rejected() {
    let (pki, other) = (Hierarchy::new("Trusted"), Hierarchy::new("Other"));
    let server = other.server();
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn server_without_its_intermediate_is_rejected() {
    let pki = Hierarchy::new("Short");
    let mut server = pki.server();
    server.chain.truncate(1);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn server_whose_issuer_has_the_right_name_and_another_key_is_rejected() {
    // Two hierarchies with the same names and different keys.
    let (pki, other) = (Hierarchy::new("Twin"), Hierarchy::new("Twin"));
    let mut server = other.server();
    server.chain[1] = CertificateDer::from(pki.ca.to_der().unwrap());
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(connect(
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
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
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
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    verify_server(&verifier, &[der(&server), der(&ca), der(&rollover)]).unwrap();

    // Without the rollover certificate nothing joins the new key to the trusted one.
    let rejected = verify_server(&verifier, &[der(&server), der(&ca)]);
    assert!(rejected.is_err(), "{rejected:?}");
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
        let verifier = CertvalServerVerifier::new(Arc::new(pe), offline()).unwrap();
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
    let verifier = CertvalServerVerifier::new(Arc::new(pe), offline()).unwrap();
    let e = rejected(verify_server(&verifier, &chain[..65]));
    assert_eq!(e, CertificateError::UnknownIssuer);
    assert_eq!(verifications.load(Ordering::Relaxed), 64);

    // All 171, which is about what one handshake message holds: the budget is spent first.
    let (pe, verifications) = count_verifications(pki.environment());
    let verifier = CertvalServerVerifier::new(Arc::new(pe), offline()).unwrap();
    let e = rejected(verify_server(&verifier, &chain));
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
    let verifier = CertvalServerVerifier::new(pki.environment(), offline())
        .unwrap()
        .with_signature_budget(2);
    verify_server(&verifier, &server.chain).unwrap();
    let verifier = CertvalServerVerifier::new(pki.environment(), offline())
        .unwrap()
        .with_signature_budget(1);
    let e = rejected(verify_server(&verifier, &server.chain));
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
        certval_status(rejected(Err(e))),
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
        .unwrap()
        .verify_server_cert(
            &server.chain[0],
            &server.chain[1..],
            &ServerName::try_from("localhost").unwrap(),
            &[],
            UnixTime::now(),
        )
        .unwrap_err();
    assert_eq!(rejected(Err(e)), CertificateError::UnknownRevocationStatus);
    // Two for the path from the environment alone, and two for the one path prepared with what the
    // server sent.
    assert_eq!(verifications.load(Ordering::Relaxed), 4);
}

#[test]
fn expired_server_is_rejected() {
    let pki = Hierarchy::new("Expired");
    let validity = Validity::new(
        Time::try_from(SystemTime::now() - 3 * DAY).unwrap(),
        Time::try_from(SystemTime::now() - DAY).unwrap(),
    );
    let server = pki.end_entity(12, validity, Some("localhost"), ID_KP_SERVER_AUTH);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(connect(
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
        let verifier = || CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        let e = rejected(connect(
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
fn server_with_a_client_certificate_is_rejected() {
    let pki = Hierarchy::new("Purpose");
    let server = pki.end_entity(13, valid_now(), Some("localhost"), ID_KP_CLIENT_AUTH);
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(connect(
        &rustls::version::TLS13,
        verifier,
        &server,
        vec![],
        "localhost",
    ));
    assert_eq!(e, CertificateError::InvalidPurpose);
}

#[test]
fn server_without_extended_key_usage_is_accepted() {
    // RFC 5280 restricts a certificate that has the extension, and no other.
    let pki = Hierarchy::new("No Purpose");
    let server = pki.server_with(|profile| profile.purpose = None);
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        connect(version, verifier, &server, vec![], "localhost").unwrap();
    }
}

/// RFC 5280 permits this, and permits refusing it, as webpki does.
#[test]
fn any_extended_key_usage_is_accepted_for_either_purpose() {
    let pki = Hierarchy::new("Any Purpose");
    let server = pki.server_with(|profile| profile.purpose = Some(ANY_EXTENDED_KEY_USAGE));
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    verify_server(&verifier, &server.chain).unwrap();

    let client = pki.end_entity(21, valid_now(), None, ANY_EXTENDED_KEY_USAGE);
    let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
    verifier
        .verify_client_cert(&client.chain[0], &client.chain[1..], UnixTime::now())
        .unwrap();
}

#[test]
fn ca_certificate_as_server_is_rejected() {
    let pki = Hierarchy::new("CA As Server");
    let server = pki.server_with(|profile| profile.ca = true);
    for version in VERSIONS {
        let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        let e = rejected(connect(version, verifier, &server, vec![], "localhost"));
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
        let pe = plain_environment([der.clone()]);
        let verifier = CertvalServerVerifier::new(Arc::new(pe), settings).unwrap();
        let tls13 = &rustls::version::TLS13;
        connect(tls13, verifier, &server, vec![], "localhost").unwrap();
    }
}

#[test]
fn server_with_a_short_rsa_key_is_rejected() {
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
    let verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
    let e = rejected(verify_server(&verifier, &server.chain));
    assert_eq!(
        certval_status(e),
        certval::Error::PathValidation(PathValidationStatus::InsufficientKeySize)
    );

    // The minimum is the settings'.
    let mut lenient = offline();
    lenient.set_min_rsa_modulus_bits(1024);
    let verifier = CertvalServerVerifier::new(pki.environment(), lenient).unwrap();
    verify_server(&verifier, &server.chain).unwrap();
}

#[test]
fn client_without_extended_key_usage_is_accepted_and_one_with_a_ca_certificate_is_rejected() {
    let pki = Hierarchy::new("Client Rules");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let run = |client: &EndEntity| {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
        handshake(
            client_config(tls13, Arc::new(server_verifier), Some(client)),
            server_config(tls13, &server, Some(Arc::new(verifier)), vec![]),
            "localhost",
        )
    };

    let no_purpose = pki.server_with(|profile| profile.purpose = None);
    run(&no_purpose).unwrap();

    let ca = pki.server_with(|profile| {
        profile.ca = true;
        profile.purpose = Some(ID_KP_CLIENT_AUTH);
    });
    assert_eq!(
        certval_status(rejected(run(&ca))),
        certval::Error::PathValidation(PathValidationStatus::InvalidBasicConstraints)
    );
}

#[test]
fn revocation_is_checked_with_what_is_at_hand() {
    let pki = Hierarchy::new("Revocation");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let crls = pki.crls(&[]);
    let root_crl = vec![crls[0].clone()];
    let ca_crl = vec![crls[1].clone()];
    let revoking = pki.crls(&[10]);
    let stapled = pki.ocsp_good(&server.cert);
    let connect_at = |revocation: RevocationChecking, crls: &[Vec<u8>], ocsp: &[u8]| {
        let (pe, settings) = pki.checking(revocation, crls);
        let verifier = CertvalServerVerifier::new(pe, settings).unwrap();
        connect(tls13, verifier, &server, ocsp.to_vec(), "localhost")
    };
    let unknown = CertificateError::UnknownRevocationStatus;

    // `Required`: every certificate's status, from CRLs for both or from the root's CRL for the
    // intermediate and a stapled response for the server.
    let required = RevocationChecking::Required;
    assert_eq!(rejected(connect_at(required, &[], &[])), unknown);
    connect_at(required, &crls, &[]).unwrap();
    connect_at(required, &root_crl, &stapled).unwrap();
    assert_eq!(rejected(connect_at(required, &root_crl, &[])), unknown);
    assert_eq!(rejected(connect_at(required, &[], &stapled)), unknown);
    let e = rejected(connect_at(required, &revoking, &[]));
    assert_eq!(e, CertificateError::Revoked);

    // `RequiredForEndEntity`: the server's status must be determined, the intermediate's need not.
    let end_entity = RevocationChecking::RequiredForEndEntity;
    connect_at(end_entity, &[], &stapled).unwrap();
    connect_at(end_entity, &ca_crl, &[]).unwrap();
    assert_eq!(rejected(connect_at(end_entity, &[], &[])), unknown);
    assert_eq!(rejected(connect_at(end_entity, &root_crl, &[])), unknown);
    let e = rejected(connect_at(end_entity, &revoking, &[]));
    assert_eq!(e, CertificateError::Revoked);

    // `WhenAvailable`: nothing need be at hand, and what is at hand counts.
    let available = RevocationChecking::WhenAvailable;
    connect_at(available, &[], &[]).unwrap();
    connect_at(available, &root_crl, &[]).unwrap();
    let e = rejected(connect_at(available, &revoking, &[]));
    assert_eq!(e, CertificateError::Revoked);

    // `Off` reads nothing.
    connect_at(RevocationChecking::Off, &revoking, &[]).unwrap();
}

#[test]
fn a_stapled_response_that_says_revoked_or_does_not_decode_vouches_for_nothing() {
    let pki = Hierarchy::new("Stapled");
    let server = pki.server();
    let crls = pki.crls(&[]);
    let root_crl = vec![crls[0].clone()];
    let connect_at = |revocation: RevocationChecking, crls: &[Vec<u8>], ocsp: &[u8]| {
        let (pe, settings) = pki.checking(revocation, crls);
        let verifier = CertvalServerVerifier::new(pe, settings).unwrap();
        let tls13 = &rustls::version::TLS13;
        connect(tls13, verifier, &server, ocsp.to_vec(), "localhost")
    };

    let revoked = pki.ocsp_revoked(&server.cert);
    for level in [
        RevocationChecking::Required,
        RevocationChecking::RequiredForEndEntity,
        RevocationChecking::WhenAvailable,
    ] {
        let e = rejected(connect_at(level, &root_crl, &revoked));
        assert_eq!(e, CertificateError::Revoked, "{level:?}");
    }

    // One that does not decode is as good as none: the status is undetermined without a CRL, and
    // the CRL's to give with one.
    let garbage = b"not an OCSP response";
    let e = rejected(connect_at(RevocationChecking::Required, &root_crl, garbage));
    assert_eq!(e, CertificateError::UnknownRevocationStatus);
    connect_at(RevocationChecking::Required, &crls, garbage).unwrap();
}

#[test]
fn revocation_levels_hold_when_the_environment_has_the_intermediate() {
    let pki = Hierarchy::new("Held Intermediate");
    let mut server = pki.server();
    // The server sends its own certificate alone.
    server.chain.truncate(1);
    let stapled = pki.ocsp_good(&server.cert);
    let verifier = |revocation: RevocationChecking, crls: &[Vec<u8>]| {
        let (pe, settings) = pki.checking_with_intermediate(revocation, crls);
        CertvalServerVerifier::new(pe, settings).unwrap()
    };
    let connect_with = |verifier: CertvalServerVerifier, ocsp: &[u8]| {
        let tls13 = &rustls::version::TLS13;
        connect(tls13, verifier, &server, ocsp.to_vec(), "localhost")
    };
    let unknown = CertificateError::UnknownRevocationStatus;

    let e = rejected(connect_with(
        verifier(RevocationChecking::Required, &[]),
        &[],
    ));
    assert_eq!(e, unknown);
    let end_entity = RevocationChecking::RequiredForEndEntity;
    assert_eq!(
        rejected(connect_with(verifier(end_entity, &[]), &[])),
        unknown
    );
    let available = RevocationChecking::WhenAvailable;
    let revoking = pki.crls(&[10]);
    let e = rejected(connect_with(verifier(available, &revoking), &[]));
    assert_eq!(e, CertificateError::Revoked);

    // With no signatures left to spend on a second attempt, through the certificates the server
    // sent, a path accepted here is the one the environment's own sources gave.
    connect_with(verifier(end_entity, &[]).with_signature_budget(0), &stapled).unwrap();
    connect_with(verifier(available, &[]).with_signature_budget(0), &[]).unwrap();
}

#[test]
fn settings_with_no_level_are_certvals_own() {
    let pki = Hierarchy::new("No Level");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;

    // Checking revocation, as certval's default settings do: an undetermined status is rejected.
    let verifier =
        CertvalServerVerifier::new(pki.environment(), CertificationPathSettings::default())
            .unwrap();
    let e = rejected(connect(tls13, verifier, &server, vec![], "localhost"));
    assert_eq!(e, CertificateError::UnknownRevocationStatus);

    // A level is undone by settings changed after it was set.
    let (pe, mut settings) = pki.checking(RevocationChecking::Required, &pki.crls(&[10]));
    settings.set_check_revocation_status(false);
    let verifier = CertvalServerVerifier::new(pe, settings).unwrap();
    connect(tls13, verifier, &server, vec![], "localhost").unwrap();

    // `Off` accepts a certificate without revocation data even when the settings are afterwards
    // made to check revocation: the level still says what becomes of an undetermined status.
    let (pe, mut settings) = pki.checking(RevocationChecking::Off, &[]);
    settings.set_check_revocation_status(true);
    let verifier = CertvalServerVerifier::new(pe, settings).unwrap();
    connect(tls13, verifier, &server, vec![], "localhost").unwrap();
}

#[test]
fn an_observer_is_told_of_each_server_accepted() {
    let pki = Hierarchy::new("Observer");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let seen = Arc::new(Mutex::new(vec![]));
    let verifier = || {
        let (pe, settings) = pki.checking(RevocationChecking::WhenAvailable, &[]);
        let seen = seen.clone();
        CertvalServerVerifier::new(pe, settings)
            .unwrap()
            .with_observer(move |path, results| {
                seen.lock().unwrap().push((path.clone(), results.clone()));
            })
    };

    let stapled = pki.ocsp_good(&server.cert);
    connect(tls13, verifier(), &server, stapled, "localhost").unwrap();
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let (path, results) = &seen[0];
        assert_eq!(path.target.as_bytes(), server.chain[0].as_ref());
        assert_eq!(path.intermediates.len(), 1);
        // Nothing settled the intermediate's status; the stapled response settled the server's.
        assert_eq!(
            results.get_revocation_source(),
            Some(vec![RevocationSource::None, RevocationSource::StapledOcsp])
        );
    }

    // Not told of a server that is rejected, here for its name.
    let e = rejected(connect(tls13, verifier(), &server, vec![], "other.example"));
    assert_eq!(e, CertificateError::NotValidForName);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn a_status_is_kept_when_a_cache_is_asked_for() {
    let pki = Hierarchy::new("Cache");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let sources_seen = |cache_statuses_for: Option<Duration>| {
        let (pe, settings) = environment_from_trust_anchors(
            [pki.root.to_der().unwrap()],
            RevocationChecking::Required,
            &pki.crls(&[]),
            cache_statuses_for,
        )
        .unwrap();
        let seen = Arc::new(Mutex::new(vec![]));
        let observed = seen.clone();
        let verifier = CertvalServerVerifier::new(Arc::new(pe), settings)
            .unwrap()
            .with_observer(move |_, results| {
                let sources = results.get_revocation_source().unwrap();
                observed.lock().unwrap().push(sources);
            });
        // One verifier, so one environment, for both handshakes.
        for _ in 0..2 {
            connect(tls13, verifier.clone(), &server, vec![], "localhost").unwrap();
        }
        let sources = seen.lock().unwrap().clone();
        sources
    };
    let from_crls = vec![RevocationSource::LocalCrl; 2];
    let from_cache = vec![RevocationSource::Cache; 2];

    assert_eq!(sources_seen(None), [from_crls.clone(), from_crls.clone()]);
    assert_eq!(sources_seen(Some(Duration::ZERO)), [from_crls, from_cache]);
}

#[test]
fn the_cache_lifetime_is_the_shorter_of_the_one_given_and_the_settings_own() {
    let pki = Hierarchy::new("Lifetime");
    let hours = |hours: u64| Duration::from_secs(hours * 3600);
    let lifetime_after = |held: Duration, given: Option<Duration>| {
        let mut pe = Arc::into_inner(pki.environment()).unwrap();
        let mut settings = CertificationPathSettings::default();
        settings.set_revocation_cache_lifetime(held);
        let level = RevocationChecking::Required;
        set_revocation_checking(&mut pe, &mut settings, level, &[], given).unwrap();
        settings.get_revocation_cache_lifetime()
    };
    // Zero is no bound, so it is the longest lifetime there is.
    assert_eq!(lifetime_after(Duration::ZERO, Some(hours(12))), hours(12));
    assert_eq!(lifetime_after(hours(6), Some(hours(12))), hours(6));
    assert_eq!(lifetime_after(hours(24), Some(hours(12))), hours(12));
    assert_eq!(lifetime_after(hours(6), Some(Duration::ZERO)), hours(6));
    assert_eq!(
        lifetime_after(Duration::ZERO, Some(Duration::ZERO)),
        Duration::ZERO
    );
    assert_eq!(lifetime_after(hours(6), None), hours(6));
}

#[test]
fn a_crl_that_does_not_decode_is_an_error() {
    let pki = Hierarchy::new("Bad CRL");
    let mut pe = Arc::into_inner(pki.environment()).unwrap();
    let mut settings = CertificationPathSettings::default();
    let level = RevocationChecking::Required;
    let bad = [b"not a CRL".to_vec()];
    let rejected = set_revocation_checking(&mut pe, &mut settings, level, &bad, None);
    assert!(matches!(rejected, Err(Error::Certval(_))));
    let source = set_revocation_checking(&mut pe, &mut settings, level, &[], None).unwrap();
    assert!(source.is_none());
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
    let issuing_ca_named = |serial: u32, padding: &str| {
        issue(
            &ca_name,
            &pki.ca_key,
            &format!("CN=Hints Issuing CA {serial}{padding}"),
            spki_of(&SigningKey::generate()),
            serial,
            valid_now(),
            true,
            None,
            None,
        )
    };
    let issuing_ca = |serial: u32| issuing_ca_named(serial, "");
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
    let verifier = verifier.with_root_hint_subjects(vec![]).unwrap();
    assert!(verifier.root_hint_subjects().is_empty());
    let other = DistinguishedName::from(subject(&pki.root));
    let verifier = verifier.with_root_hint_subjects(vec![other]).unwrap();
    assert_eq!(hinted(&verifier), [subject(&pki.root)]);

    // Names that might not fit in a handshake are rejected: more than 64,000 bytes, two of them
    // for each name's length.
    let name_of = |len: usize| DistinguishedName::from(vec![0u8; len]);
    let fitting = vec![name_of(63_000), name_of(996)];
    let verifier = verifier.with_root_hint_subjects(fitting).unwrap();
    assert_eq!(verifier.root_hint_subjects().len(), 2);
    // The most that is accepted does go through a handshake.
    let (server, client) = (pki.server(), pki.client());
    for version in VERSIONS {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        handshake(
            client_config(version, Arc::new(server_verifier), Some(&client)),
            server_config(version, &server, Some(Arc::new(verifier.clone())), vec![]),
            "localhost",
        )
        .unwrap();
    }
    let too_large = vec![name_of(63_000), name_of(997)];
    let e = verifier.with_root_hint_subjects(too_large).unwrap_err();
    assert_eq!(e, Error::RootHintsTooLarge);

    // With CAs beneath it, they are named and it is not.
    let issuing_cas: Vec<Certificate> = (0..60).map(|i| issuing_ca(200 + i)).collect();
    let mut held: Vec<&Certificate> = vec![&pki.ca];
    held.extend(&issuing_cas);
    let verifier = client_verifier_holding(&pki, &held);
    let mut expected: Vec<Vec<u8>> = issuing_cas.iter().map(subject).collect();
    expected.sort();
    assert_eq!(hinted(&verifier), expected);

    // However many there are, while their names fit in a handshake: past 64,000 bytes, two of
    // them for each name's length, none are named. Each of these names takes 2,043.
    let padding = "x".repeat(2_000);
    let long_named: Vec<Certificate> = (0..32)
        .map(|i| issuing_ca_named(300 + i, &padding))
        .collect();
    assert_eq!(subject(&long_named[0]).len() + 2, 2_043);
    let mut held: Vec<&Certificate> = vec![&pki.ca];
    held.extend(&long_named[..31]);
    let verifier = client_verifier_holding(&pki, &held);
    assert_eq!(verifier.root_hint_subjects().len(), 31);
    held.push(&long_named[31]);
    let verifier = client_verifier_holding(&pki, &held);
    assert!(verifier.root_hint_subjects().is_empty());
}

#[test]
fn client_certificate_is_accepted() {
    let pki = Hierarchy::new("Mutual");
    let (server, client) = (pki.server(), pki.client());
    for version in VERSIONS {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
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
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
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
fn client_with_a_server_certificate_or_a_revoked_one_is_rejected() {
    let pki = Hierarchy::new("Client");
    let server = pki.server();
    let tls13 = &rustls::version::TLS13;
    let run = |verifier: CertvalClientVerifier, client: &EndEntity| {
        let server_verifier = CertvalServerVerifier::new(pki.environment(), offline()).unwrap();
        handshake(
            client_config(tls13, Arc::new(server_verifier), Some(client)),
            server_config(tls13, &server, Some(Arc::new(verifier)), vec![]),
            "localhost",
        )
    };

    let verifier = CertvalClientVerifier::new(pki.environment(), offline()).unwrap();
    assert_eq!(
        rejected(run(verifier, &server)),
        CertificateError::InvalidPurpose
    );

    let client = pki.client();
    let checking = |revocation: RevocationChecking, crls: &[Vec<u8>]| {
        let (pe, settings) = pki.checking(revocation, crls);
        CertvalClientVerifier::new(pe, settings).unwrap()
    };
    let required = RevocationChecking::Required;
    run(checking(required, &pki.crls(&[])), &client).unwrap();
    let e = rejected(run(checking(required, &[]), &client));
    assert_eq!(e, CertificateError::UnknownRevocationStatus);
    run(checking(RevocationChecking::WhenAvailable, &[]), &client).unwrap();
    let e = rejected(run(checking(required, &pki.crls(&[20])), &client));
    assert_eq!(e, CertificateError::Revoked);
}

#[test]
fn a_verifier_needs_a_trust_anchor() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let pe = Arc::new(pe);
    let e = CertvalClientVerifier::new(pe.clone(), offline()).unwrap_err();
    assert_eq!(e, Error::NoTrustAnchors);
    let e = CertvalServerVerifier::new(pe, offline()).unwrap_err();
    assert_eq!(e, Error::NoTrustAnchors);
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
        CertvalServerVerifier::new(Arc::new(pe), offline()).unwrap()
    };
    let tls13 = &rustls::version::TLS13;
    connect(tls13, verifier(), &pki.server(), vec![], "localhost").unwrap();

    let untrusted = Hierarchy::new("Other").server();
    let e = rejected(connect(tls13, verifier(), &untrusted, vec![], "localhost"));
    assert_eq!(e, CertificateError::UnknownIssuer);
}

#[test]
fn an_environment_is_made_only_from_trust_anchors_that_decode() {
    let root = Hierarchy::new("Anchors").root.to_der().unwrap();
    let truncated = root[..root.len() - 1].to_vec();
    let off = RevocationChecking::Off;
    assert!(matches!(
        environment_from_trust_anchors([root.clone(), truncated], off, &[], None),
        Err(Error::Certval(_))
    ));
    assert!(matches!(
        environment_from_trust_anchors([[0u8; 0]; 0], off, &[], None),
        Err(Error::NoTrustAnchors)
    ));
    // Nor with a CRL that does not decode.
    assert!(matches!(
        environment_from_trust_anchors([root], RevocationChecking::Required, &[vec![0x30]], None),
        Err(Error::Certval(_))
    ));
}
