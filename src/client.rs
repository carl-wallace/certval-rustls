//! Verifying client certificates in a server.

use std::collections::BTreeSet;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::UnixTime;
use rustls::server::danger::ClientCertVerified;
use rustls::server::danger::ClientCertVerifier;
use rustls::DigitallySignedStruct;
use rustls::DistinguishedName;
use rustls::SignatureScheme;

use const_oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use der::Encode;

use crate::error::refused;
use crate::error::Error;
use crate::verifier::Verifier;
use certval::get_trust_anchor_name;
use certval::CertificationPathSettings;
use certval::PkiEnvironment;

/// The most CAs named to clients as hints; with more to name, none are.
const MAX_HINTED_CAS: usize = 50;

/// The names of the CAs in `pe` that issue clients' certificates, for clients to choose a
/// certificate by: the subjects of its intermediates under which it holds no other CA's
/// certificate. A trust anchor is never named. Empty when there are more than
/// [`MAX_HINTED_CAS`], a list too long to be of use to a client.
fn leaf_ca_names(pe: &PkiEnvironment) -> Vec<DistinguishedName> {
    let intermediates = pe.get_intermediates().unwrap_or_default();
    let names = |cert: &certval::PDVCertificate| {
        let tbs = cert.decoded().tbs_certificate();
        Some((tbs.subject().to_der().ok()?, tbs.issuer().to_der().ok()?))
    };
    // Names with a CA beneath them, compared by encoding. A self-issued certificate, as for a new
    // key under an old name, puts no CA beneath its name.
    let mut issuers: BTreeSet<Vec<u8>> = intermediates
        .iter()
        .filter_map(|cert| names(cert))
        .filter(|(subject, issuer)| subject != issuer)
        .map(|(_, issuer)| issuer)
        .collect();
    let anchors = pe.get_trust_anchors();
    issuers.extend(
        anchors
            .iter()
            .filter_map(|anchor| get_trust_anchor_name(anchor.decoded()).ok()?.to_der().ok()),
    );
    let leaf_cas: BTreeSet<Vec<u8>> = intermediates
        .iter()
        .filter_map(|cert| names(cert))
        .map(|(subject, _)| subject)
        .filter(|subject| !issuers.contains(subject))
        .collect();
    if leaf_cas.len() > MAX_HINTED_CAS {
        return vec![];
    }
    leaf_cas.into_iter().map(DistinguishedName::from).collect()
}

/// A rustls `ClientCertVerifier` that validates client certificates with certval.
///
/// A path is built from the client's certificate to a trust anchor of the `PkiEnvironment`, through
/// the environment's own intermediates or the ones the client sent, and validated as RFC 5280
/// describes under the settings given, with `id-kp-clientAuth` required of the certificate and
/// permitted across the path, and digitalSignature required of the certificate when it has a key
/// usage extension. The certificate identifies the client; what the client may do is the
/// application's decision, from the certificate rustls hands it.
///
/// The client's certificate is also held to more than RFC 5280 asks, as suits TLS. It must have an
/// extended key usage extension, it must not be a CA's certificate, and an RSA key in it must be
/// no shorter than the settings' minimum RSA modulus, 2048 bits unless set otherwise. A
/// certificate that is itself a trust anchor is held to the last only.
///
/// Verification happens inside the handshake, which does not wait: nothing is fetched. TLS
/// 1.3 lets a client staple an OCSP response, but rustls passes none on, so revocation is checked
/// with the CRLs given to [`with_crls`](Self::with_crls) and what the environment's CRL sources
/// hold. With revocation checking on and none of those covering a certificate, the handshake fails.
///
/// Signatures, on certificates and on the handshake alike, are verified by the environment's
/// registered providers.
///
/// # Example
///
/// ```
/// use std::sync::Arc;
///
/// use certval::{CertificationPathSettings, PkiEnvironment};
/// use certval_rustls::CertvalClientVerifier;
///
/// # fn example(
/// #     pe: PkiEnvironment,
/// #     provider: Arc<rustls::crypto::CryptoProvider>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// let mut settings = CertificationPathSettings::default();
/// settings.set_check_revocation_status(false);
///
/// // The environment's trust anchors are the ones a client certificate must chain to.
/// let verifier = CertvalClientVerifier::new(Arc::new(pe), settings)?;
/// let config = rustls::ServerConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .with_client_cert_verifier(Arc::new(verifier));
/// # let _ = config;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CertvalClientVerifier {
    verifier: Verifier,
    hints: Vec<DistinguishedName>,
    mandatory: bool,
}

impl CertvalClientVerifier {
    /// A verifier that validates with `pe` under `settings`, and requires a client certificate.
    /// The time of interest in `settings` is replaced by the handshake's time, and its extended key
    /// usage by `id-kp-clientAuth`; digitalSignature is added to its key usage.
    ///
    /// Clients are sent, as hints for choosing a certificate, the names of the CAs in `pe` that
    /// issue their certificates: its intermediates under which it holds no other CA's certificate.
    /// Trust anchors are not named, and nothing is sent when `pe` holds no intermediates or there
    /// would be more than 50 names. [`with_root_hint_subjects`](Self::with_root_hint_subjects)
    /// sets other names.
    ///
    /// [`Error::NoTrustAnchors`] when `pe` holds no trust anchor, since no client certificate
    /// could then be accepted.
    pub fn new(
        pe: Arc<PkiEnvironment>,
        settings: CertificationPathSettings,
    ) -> Result<Self, Error> {
        if pe.get_trust_anchors().is_empty() {
            return Err(Error::NoTrustAnchors);
        }
        let hints = leaf_ca_names(&pe);
        Ok(Self {
            verifier: Verifier::new(pe, settings),
            hints,
            mandatory: true,
        })
    }

    /// Accept a client that presents no certificate; one that presents a certificate must still
    /// present a valid one.
    pub fn allow_unauthenticated(mut self) -> Self {
        self.mandatory = false;
        self
    }

    /// The names to send to clients as hints for choosing a certificate, in place of the ones
    /// [`new`](Self::new) takes from the environment: an empty list for none.
    pub fn with_root_hint_subjects(mut self, hints: Vec<DistinguishedName>) -> Self {
        self.hints = hints;
        self
    }

    /// DER-encoded CRLs to check revocation with. They are read at each handshake, so this suits
    /// CRLs of modest size; a large CRL belongs in a CRL source registered on the
    /// `PkiEnvironment`, which reads it once.
    pub fn with_crls(mut self, crls: Vec<Vec<u8>>) -> Self {
        self.verifier.crls = crls;
        self
    }

    /// The handshake signature schemes to offer, in order of preference, in place of
    /// [`default_signature_schemes`](crate::default_signature_schemes): for an environment whose
    /// providers verify more, or fewer, algorithms than this build's certval software.
    pub fn with_signature_schemes(mut self, schemes: Vec<SignatureScheme>) -> Self {
        self.verifier.schemes = schemes;
        self
    }

    /// The signature verifications allowed while a path is sought through the certificates the
    /// client sent, in place of [`DEFAULT_SIGNATURE_BUDGET`](crate::DEFAULT_SIGNATURE_BUDGET). The
    /// peer chooses those certificates, and can shape them to cost as many verifications as it is
    /// given. When the budget is spent with no valid path found, the certificate is refused with
    /// certval's `ProcessingLimitExceeded`.
    ///
    /// One is taken for each issuer examined where several certificates bear the issuer's name,
    /// and one for each certificate of a path before it is validated. A path through the
    /// environment's own intermediates is tried first and is not counted, nor are the signatures
    /// on revocation data. A hierarchy with many certificates under one name, as around a bridge,
    /// may need more than the default.
    pub fn with_signature_budget(mut self, verifications: usize) -> Self {
        self.verifier.signature_budget = verifications;
        self
    }
}

impl ClientCertVerifier for CertvalClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let settings = self.verifier.settings_for(now, ID_KP_CLIENT_AUTH)?;
        self.verifier
            .validate(&settings, ID_KP_CLIENT_AUTH, end_entity, intermediates, &[])
            .map_err(refused)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_signature(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier.verify_signature(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.schemes.clone()
    }
}
