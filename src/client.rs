//! Verifying client certificates in a server.

use std::collections::BTreeSet;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

use const_oid::db::rfc5280::ID_KP_CLIENT_AUTH;
use der::Encode;

use crate::error::{rejected, Error};
#[cfg(feature = "alternates")]
use crate::verifier::AlternateChecking;
use crate::verifier::Verifier;
use certval::{
    get_trust_anchor_name, CertificationPath, CertificationPathResults, CertificationPathSettings,
    PkiEnvironment,
};

/// The most bytes the hints may take when encoded, each name with two for its length. They travel
/// in the certificate request, which has 65,535 bytes for all it carries and which a client must
/// be able to take in. A rustls server panics when asked to encode more than fits, and a rustls
/// client was measured to reject a request whose hints passed 64,390 bytes under TLS 1.2 and
/// 64,436 under TLS 1.3, with the handful of signature schemes this crate offers. This is set
/// a little below those.
const MAX_ROOT_HINTS_LEN: usize = 64_000;

/// Whether `hints` can be sent to a client: whether, each with two bytes for its length, they
/// come to no more than [`MAX_ROOT_HINTS_LEN`].
fn hints_fit(hints: &[DistinguishedName]) -> bool {
    let encoded: usize = hints.iter().map(|name| name.as_ref().len() + 2).sum();
    encoded <= MAX_ROOT_HINTS_LEN
}

/// The names of the CAs in `pe` that issue clients' certificates, for clients to choose a
/// certificate by: the subjects of its intermediates under which it holds no other CA's
/// certificate. A trust anchor is never named. Empty when the names would not fit in a handshake.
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
    let hints: Vec<DistinguishedName> = leaf_cas.into_iter().map(DistinguishedName::from).collect();
    if !hints_fit(&hints) {
        return vec![];
    }
    hints
}

/// A rustls `ClientCertVerifier` that validates client certificates with certval.
///
/// A path is built from the client's certificate to a trust anchor of the `PkiEnvironment`, through
/// the environment's own intermediates or the ones the client sent, and validated as RFC 5280
/// describes under the settings given, with `id-kp-clientAuth` required of the certificate, and
/// digitalSignature required of the certificate when it has a key usage extension. An extended
/// key usage in a CA's certificate constrains the path only when the settings say so, with
/// `set_extended_key_usage_path`: RFC 5280 gives it no such meaning. The certificate identifies
/// the client; what the client may do is the application's decision, from the certificate rustls
/// hands it.
///
/// The client's certificate is also held to more than RFC 5280 asks, as suits TLS. It must not be a
/// CA's certificate, and an RSA key in it must be no shorter than the settings' minimum RSA
/// modulus, 2048 bits unless set otherwise. A certificate that is itself a trust anchor is held
/// to the last only. A certificate with no extended key usage extension is accepted, as RFC 5280
/// has it: the extension restricts a certificate that has it. So is one whose extension holds
/// `anyExtendedKeyUsage`, which RFC 5280 permits and rustls's webpki verifiers do not accept.
///
/// Verification happens inside the handshake, which does not wait: nothing is fetched. TLS
/// 1.3 lets a client staple an OCSP response, but rustls passes none on, so revocation is checked
/// with what the environment's CRL sources hold. A certificate they say is revoked is rejected.
/// What happens to one they do not cover is for
/// [`set_revocation_checking`](crate::set_revocation_checking) to say, on the environment and
/// settings the verifier is made from; settings it was not applied to reject such a certificate
/// when they check revocation, as `CertificationPathSettings::default()` does.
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
/// use certval_rustls::{set_revocation_checking, CertvalClientVerifier, RevocationChecking};
///
/// # fn example(
/// #     mut pe: PkiEnvironment,
/// #     crls: Vec<Vec<u8>>,
/// #     provider: Arc<rustls::crypto::CryptoProvider>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// // A client certificate is rejected unless a CRL covers it. No stapled response comes with one.
/// let mut settings = CertificationPathSettings::default();
/// set_revocation_checking(
///     &mut pe,
///     &mut settings,
///     RevocationChecking::RequiredForEndEntity,
///     &crls,
///     None,
/// )?;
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
    /// Trust anchors are not named, and nothing is sent when `pe` holds no intermediates, or when
    /// the names come to more than the 64,000 bytes a handshake has room for.
    /// [`with_root_hint_subjects`](Self::with_root_hint_subjects) sets other names.
    ///
    /// [`Error::NoTrustAnchors`] when `pe` holds no trust anchor, since no client certificate
    /// could then be accepted.
    pub fn new(
        pe: Arc<PkiEnvironment>,
        settings: CertificationPathSettings,
    ) -> Result<Self, Error> {
        let verifier = Verifier::new(pe, settings)?;
        let hints = leaf_ca_names(&verifier.pe);
        Ok(Self {
            verifier,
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
    /// [`new`](Self::new) takes from the environment: an empty list for none. The names are sent
    /// as given; nothing is asked of them but that they fit.
    ///
    /// [`Error::RootHintsTooLarge`] when the names, each with two bytes for its length, come to
    /// more than 64,000 bytes. The request that carries them has 65,535 bytes for everything in
    /// it, and a client that cannot take it in cannot connect.
    pub fn with_root_hint_subjects(mut self, hints: Vec<DistinguishedName>) -> Result<Self, Error> {
        if !hints_fit(&hints) {
            return Err(Error::RootHintsTooLarge);
        }
        self.hints = hints;
        Ok(self)
    }

    /// Has `observer` called each time a client's certificate is accepted, with the path it was
    /// accepted through and certval's results for that path: the trust anchor and intermediates
    /// used, which need not be the ones the client sent, the policies valid for the path, and what
    /// settled each certificate's revocation status, if anything did. Where an alternate
    /// certificate was accepted, the target is the alternate. The observer is not called for a
    /// certificate that is rejected, and it returns nothing: it cannot reject a client.
    ///
    /// The observer runs inside the handshake, so it must return quickly and not block. rustls
    /// tells a verifier nothing of the connection it is verifying for; the path's target is the
    /// client's certificate, which the application also has from the connection's
    /// `peer_certificates()`.
    pub fn with_observer(
        mut self,
        observer: impl Fn(&CertificationPath, &CertificationPathResults) + Send + Sync + 'static,
    ) -> Self {
        self.verifier.observer = Some(Arc::new(observer));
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
    /// given. When the budget is spent with no valid path found, the certificate is rejected with
    /// certval's `ProcessingLimitExceeded`.
    ///
    /// One is taken for each issuer examined where several certificates bear the issuer's name,
    /// and one for each certificate of a path before it is validated. A path through the
    /// environment's own intermediates is tried first and is not counted, nor are the signatures
    /// on revocation data. A hierarchy with many certificates under one name, as around a bridge,
    /// may need more than the default. The budget is for one handshake: where alternates are tried,
    /// they share it with the certificate that carries them.
    pub fn with_signature_budget(mut self, verifications: usize) -> Self {
        self.verifier.signature_budget = verifications;
        self
    }

    /// Whether the alternate certificates embedded in a client's certificate are tried, and whether
    /// before or after that certificate itself. They are ignored unless this is called.
    /// **Experimental**, as the `alternates` feature is.
    ///
    /// Each certificate is tried in the same way and stands on its own, so an alternate can be
    /// accepted when the certificate that carries it has been revoked. When none validates, the
    /// error is the client certificate's own.
    ///
    /// rustls knows nothing of alternates: when one is accepted, the connection's
    /// `peer_certificates()` still begins with the certificate the client sent, which may not
    /// have validated. The two have the same subject, key and names; the issuer, the serial number
    /// and the extensions an issuer sets, certificate policies among them, are the alternate's own.
    /// **An application that authorizes clients by any of those**, as by issuer and serial number,
    /// must take the alternate from [`with_observer`](Self::with_observer), as the target of the
    /// path it is given: in the certificate sent, they may be values no trusted CA
    /// vouched for.
    ///
    /// The hints sent to clients are not changed. They name the CAs in the environment, which may
    /// include an alternate's issuer but not that of the certificate carrying it, and a client
    /// that chooses by them then finds no certificate to send. Such a client needs
    /// [`with_root_hint_subjects`](Self::with_root_hint_subjects), with the carrying certificate's
    /// issuer among the names, or with no names.
    #[cfg(feature = "alternates")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alternates")))]
    pub fn with_alternates(mut self, checking: AlternateChecking) -> Self {
        self.verifier.alternate_checking = checking;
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
        let (_, path, results) = self
            .verifier
            .validate_peer(&settings, end_entity, intermediates, &[])
            .map_err(rejected)?;
        self.verifier.observe(&path, &results);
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
