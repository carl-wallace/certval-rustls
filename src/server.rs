//! Verifying a server's certificate in a client.

use std::sync::Arc;

#[cfg(feature = "turducken")]
use log::debug;
use log::warn;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::danger::ServerCertVerified;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use rustls::CertificateError;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
#[cfg(feature = "turducken")]
use turducken_alternates::alternates;

use const_oid::db::rfc5280::ID_KP_SERVER_AUTH;

use crate::error::refused;
use crate::name;
use crate::verifier::Verifier;
use certval::CertificationPathSettings;
use certval::PkiEnvironment;

/// A rustls `ServerCertVerifier` that validates the server's certificate with certval.
///
/// A path is built from the server's certificate to a trust anchor of the `PkiEnvironment`, through
/// the environment's own intermediates or the ones the server sent, and validated as RFC 5280
/// describes under the settings given: certificate policies, name constraints, and revocation when
/// the settings ask for it. The server's name is then matched against the certificate's subject
/// alternative names, `id-kp-serverAuth` is required of the certificate and permitted across the
/// path, and digitalSignature is required of the certificate when it has a key usage extension.
///
/// The server's certificate is also held to more than RFC 5280 asks, as suits TLS. It must have an
/// extended key usage extension, it must not be a CA's certificate, and an RSA key in it must be
/// no shorter than the settings' minimum RSA modulus, 2048 bits unless set otherwise. A
/// certificate that is itself a trust anchor is held to the last only.
///
/// Verification happens inside the handshake, which does not wait: nothing is fetched. Revocation
/// is checked with the OCSP response the server stapled, the CRLs given to
/// [`with_crls`](Self::with_crls), and what the environment's CRL sources hold. rustls passes on
/// the response for the server's own certificate only, so an intermediate's status comes from a CRL
/// even when the server staples. With revocation checking on and none of those covering a
/// certificate, the handshake fails; that is `set_check_revocation_status`'s meaning, and an
/// application that wants otherwise turns it off.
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
/// use certval_rustls::CertvalServerVerifier;
///
/// # fn example(provider: Arc<rustls::crypto::CryptoProvider>) -> Result<(), rustls::Error> {
/// // An environment with certval's software and the application's trust anchors, e.g. from a
/// // certval-stores crate through `prepare_certval_environment`.
/// let mut pe = PkiEnvironment::default();
/// pe.populate_5280_pki_environment();
///
/// let mut settings = CertificationPathSettings::default();
/// settings.set_check_revocation_status(false);
///
/// let verifier = CertvalServerVerifier::new(Arc::new(pe), settings);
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
    #[cfg(feature = "turducken")]
    try_alternates: bool,
}

impl CertvalServerVerifier {
    /// A verifier that validates with `pe` under `settings`. The time of interest in `settings` is
    /// replaced by the handshake's time, and its extended key usage by `id-kp-serverAuth`;
    /// digitalSignature is added to its key usage.
    pub fn new(pe: Arc<PkiEnvironment>, settings: CertificationPathSettings) -> Self {
        Self {
            verifier: Verifier::new(pe, settings),
            #[cfg(feature = "turducken")]
            try_alternates: false,
        }
    }

    /// DER-encoded CRLs to check revocation with, beside a stapled OCSP response. They are read at
    /// each handshake, so this suits CRLs of modest size; a large CRL belongs in a CRL source
    /// registered on the `PkiEnvironment`, which reads it once.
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
    /// server sent, in place of [`DEFAULT_SIGNATURE_BUDGET`](crate::DEFAULT_SIGNATURE_BUDGET). The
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

    /// Also tries the alternate certificates embedded in a server's certificate, which are
    /// otherwise ignored. **Experimental**, as [`turducken`](crate::turducken) is.
    ///
    /// When no path validates for the server's certificate, each alternate is tried in the same
    /// way, and the name is matched against the one that validates. Each stands on its own, so an
    /// alternate can be accepted when the certificate that carries it has been revoked. When none
    /// validates, the error is the server certificate's own.
    #[cfg(feature = "turducken")]
    #[cfg_attr(docsrs, doc(cfg(feature = "turducken")))]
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
            self.verifier.validate(
                &settings,
                ID_KP_SERVER_AUTH,
                certificate,
                intermediates,
                ocsp_response,
            )
        };
        let validated = validate(end_entity);
        #[cfg(feature = "turducken")]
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
                        .inspect_err(|e| debug!("alternate certificate refused: {e}"))
                        .ok()
                })
                .ok_or(e)
        });
        let cert = validated.map_err(refused)?;
        if !name::is_valid_for(&cert, server_name) {
            warn!("certificate refused for {server_name:?}: none of its names matches");
            return Err(CertificateError::NotValidForName.into());
        }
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
