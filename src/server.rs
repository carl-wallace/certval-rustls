//! Verifying a server's certificate in a client.

use std::sync::Arc;

use log::debug;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

use const_oid::db::rfc5280::ID_KP_SERVER_AUTH;

use crate::error::{rejected, Error};
use crate::name;
use crate::verifier::Verifier;
#[cfg(feature = "alternates")]
use alternate_certificates::alternates;
use certval::{
    CertificationPath, CertificationPathResults, CertificationPathSettings, PkiEnvironment,
};

/// A rustls `ServerCertVerifier` that validates the server's certificate with certval.
///
/// A path is built from the server's certificate to a trust anchor of the `PkiEnvironment`, through
/// the environment's own intermediates or the ones the server sent, and validated as RFC 5280
/// describes under the settings given: certificate policies, name constraints, and revocation when
/// the settings ask for it. The server's name is then matched against the certificate's subject
/// alternative names, `id-kp-serverAuth` is required of the certificate, and digitalSignature is
/// required of the certificate when it has a key usage extension. An extended key usage in a CA's
/// certificate constrains the path only when the settings say so, with
/// `set_extended_key_usage_path`: RFC 5280 gives it no such meaning.
///
/// The server's certificate is also held to more than RFC 5280 asks, as suits TLS. It must not be a
/// CA's certificate, and an RSA key in it must be no shorter than the settings' minimum RSA
/// modulus, 2048 bits unless set otherwise. A certificate that is itself a trust anchor is held
/// to the last only. A certificate with no extended key usage extension is accepted, as RFC 5280
/// has it: the extension restricts a certificate that has it.
///
/// Verification happens inside the handshake, which does not wait: nothing is fetched. Revocation
/// is checked with the OCSP response the server stapled and what the environment's CRL sources
/// hold. rustls passes on the response for the server's own certificate only, so an intermediate's
/// status comes from a CRL even when the server staples. A certificate either says is revoked is
/// rejected. What happens to one that neither covers is for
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
/// use certval_rustls::{environment_from_trust_anchors, CertvalServerVerifier, RevocationChecking};
///
/// # fn example(
/// #     root_der: Vec<u8>,
/// #     crls: Vec<Vec<u8>>,
/// #     provider: Arc<rustls::crypto::CryptoProvider>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// // An environment with certval's software and the application's trust anchors. A certval-stores
/// // crate makes one with its intermediates as well, through `prepare_certval_environment`.
/// // Revocation is checked with the CRLs given and a stapled response; a certificate that neither
/// // covers is accepted.
/// let (pe, settings) = environment_from_trust_anchors(
///     [root_der],
///     RevocationChecking::WhenAvailable,
///     &crls,
///     None,
/// )?;
///
/// let verifier = CertvalServerVerifier::new(Arc::new(pe), settings)?;
/// let config = rustls::ClientConfig::builder_with_provider(provider)
///     .with_safe_default_protocol_versions()?
///     .dangerous()
///     .with_custom_certificate_verifier(Arc::new(verifier))
///     .with_no_client_auth();
/// # let _ = config;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CertvalServerVerifier {
    verifier: Verifier,
    #[cfg(feature = "alternates")]
    try_alternates: bool,
}

impl CertvalServerVerifier {
    /// A verifier that validates with `pe` under `settings`. The time of interest in `settings` is
    /// replaced by the handshake's time, and its extended key usage by `id-kp-serverAuth`;
    /// digitalSignature is added to its key usage.
    ///
    /// [`Error::NoTrustAnchors`] when `pe` holds no trust anchor, since no server certificate
    /// could then be accepted.
    pub fn new(
        pe: Arc<PkiEnvironment>,
        settings: CertificationPathSettings,
    ) -> Result<Self, Error> {
        Ok(Self {
            verifier: Verifier::new(pe, settings)?,
            #[cfg(feature = "alternates")]
            try_alternates: false,
        })
    }

    /// The handshake signature schemes to offer, in order of preference, in place of
    /// [`default_signature_schemes`](crate::default_signature_schemes): for an environment whose
    /// providers verify more, or fewer, algorithms than this build's certval software.
    pub fn with_signature_schemes(mut self, schemes: Vec<SignatureScheme>) -> Self {
        self.verifier.schemes = schemes;
        self
    }

    /// The signature verifications allowed while a path is sought through the certificates the
    /// server sent, in place of [`DEFAULT_SIGNATURE_BUDGET`](crate::DEFAULT_SIGNATURE_BUDGET). The
    /// peer chooses those certificates, and can shape them to cost as many verifications as it is
    /// given. When the budget is spent with no valid path found, the certificate is rejected with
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

    /// Has `observer` called each time a server's certificate is accepted, with the path it was
    /// accepted through and certval's results for that path: the trust anchor and intermediates
    /// used, which need not be the ones the server sent, the policies valid for the path, and what
    /// settled each certificate's revocation status, if anything did. Where an alternate
    /// certificate was accepted, the target is the alternate. The observer is not called for a
    /// certificate that is rejected, and it returns nothing: it cannot reject a server.
    ///
    /// The observer runs inside the handshake, so it must return quickly and not block. rustls
    /// tells a verifier nothing of the connection it is verifying for; the path's target is the
    /// server's certificate, which the application also has from the connection's
    /// `peer_certificates()`.
    pub fn with_observer(
        mut self,
        observer: impl Fn(&CertificationPath, &CertificationPathResults) + Send + Sync + 'static,
    ) -> Self {
        self.verifier.observer = Some(Arc::new(observer));
        self
    }

    /// Also tries the alternate certificates embedded in a server's certificate, which are
    /// otherwise ignored. **Experimental**, as the `alternates` feature is.
    ///
    /// When no path validates for the server's certificate, each alternate is tried in the same
    /// way, and the name is matched against the one that validates. Each stands on its own, so an
    /// alternate can be accepted when the certificate that carries it has been revoked. When none
    /// validates, the error is the server certificate's own.
    ///
    /// rustls knows nothing of alternates: when one is accepted, the connection's
    /// `peer_certificates()` still begins with the certificate the server sent, which did not
    /// validate. The two have the same subject, key and names; the issuer, the serial number and
    /// the extensions an issuer sets, certificate policies among them, are the alternate's own.
    /// An application that reads any of those takes the alternate from
    /// [`with_observer`](Self::with_observer), as the target of the path it is given.
    #[cfg(feature = "alternates")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alternates")))]
    pub fn with_alternates(mut self) -> Self {
        self.try_alternates = true;
        self
    }
}

impl ServerCertVerifier for CertvalServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let settings = self.verifier.settings_for(now, ID_KP_SERVER_AUTH)?;
        let validate = |certificate: &[u8]| {
            self.verifier
                .validate(&settings, certificate, intermediates, ocsp_response)
        };
        let validated = validate(end_entity);
        #[cfg(feature = "alternates")]
        let validated = validated.or_else(|e| {
            if !self.try_alternates {
                return Err(e);
            }
            debug!("trying the alternates of a certificate with no valid path: {e}");
            let alternates = alternates(end_entity);
            for reason in &alternates.skipped {
                debug!("alternates left out: {reason}");
            }
            alternates
                .certificates
                .iter()
                .find_map(|alternate| {
                    validate(alternate)
                        .inspect_err(|e| debug!("alternate certificate rejected: {e}"))
                        .ok()
                })
                .ok_or(e)
        });
        let (cert, path, results) = validated.map_err(rejected)?;
        if !name::is_valid_for(&cert, server_name) {
            debug!("certificate rejected for {server_name:?}: none of its names matches");
            return Err(CertificateError::NotValidForName.into());
        }
        self.verifier.observe(&path, &results);
        Ok(ServerCertVerified::assertion())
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
