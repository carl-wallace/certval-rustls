//! What the server's and the client's verifier share.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;
use const_oid::db::rfc5912::{ID_RSASSA_PSS, RSA_ENCRYPTION};
use der::asn1::ObjectIdentifier;
use der::Decode;
use log::debug;
use pkcs1::RsaPublicKeyRef;
use x509_cert::ext::pkix::KeyUsages;

use crate::error::Error;
use crate::path::{self, SignatureBudget};
use crate::signature;
#[cfg(feature = "alternates")]
use alternate_certificates::alternates;
use certval::{
    CertificationPath, CertificationPathResults, CertificationPathSettings, ExtensionProcessing,
    PDVCertificate, PDVExtension, PathValidationStatus, PkiEnvironment, TimeOfInterest,
};

/// The length in bits of the modulus of `cert`'s key when that key is RSA and decodes.
fn rsa_modulus_bits(cert: &PDVCertificate) -> Option<usize> {
    let spki = cert.decoded().tbs_certificate().subject_public_key_info();
    if spki.algorithm.oid != RSA_ENCRYPTION && spki.algorithm.oid != ID_RSASSA_PSS {
        return None;
    }
    let key = RsaPublicKeyRef::from_der(spki.subject_public_key.raw_bytes()).ok()?;
    let modulus = key.modulus.as_bytes();
    let first = *modulus.first()?;
    Some(modulus.len() * 8 - first.leading_zeros() as usize)
}

/// What a TLS peer's certificate must meet beside RFC 5280, which asks none of it:
///
/// - its key, when RSA, is no shorter than the settings' minimum RSA modulus, which certval asks
///   only of the keys that verify certificates, and this key verifies the handshake;
/// - it is not a CA's certificate.
///
/// A certificate that is itself a trust anchor is held to the first only, since the application
/// chose to trust it as it is. The purpose the handshake asks of the certificate is not checked
/// here: certval's validation has already rejected a certificate whose extended key usage
/// extension lacks it, and, as RFC 5280 has it, one without the extension is not restricted.
fn check_end_entity(
    pe: &PkiEnvironment,
    settings: &CertificationPathSettings,
    target: &PDVCertificate,
) -> certval::Result<()> {
    let minimum_bits = usize::from(settings.get_min_rsa_modulus_bits());
    if rsa_modulus_bits(target).is_some_and(|bits| bits < minimum_bits) {
        return Err(certval::Error::PathValidation(
            PathValidationStatus::InsufficientKeySize,
        ));
    }
    if pe.is_cert_a_trust_anchor(target).is_ok() {
        return Ok(());
    }
    if let Some(PDVExtension::BasicConstraints(basic_constraints)) =
        target.get_extension(&ID_CE_BASIC_CONSTRAINTS)?
    {
        if basic_constraints.ca {
            return Err(certval::Error::PathValidation(
                PathValidationStatus::InvalidBasicConstraints,
            ));
        }
    }
    Ok(())
}

/// The alternates embedded in `end_entity`, rebuilt, in the order they are embedded. Why any was
/// left out is logged.
#[cfg(feature = "alternates")]
fn embedded_alternates(end_entity: &CertificateDer<'_>) -> Vec<Vec<u8>> {
    let alternates = alternates(end_entity);
    for reason in &alternates.skipped {
        debug!("alternates left out: {reason}");
    }
    alternates.certificates
}

/// The certificates to try for a peer that sent `end_entity`, in order: that certificate, and the
/// alternates embedded in it where `checking` puts them.
#[cfg(feature = "alternates")]
fn certificates_to_try(
    end_entity: &CertificateDer<'_>,
    checking: AlternateChecking,
) -> Vec<Vec<u8>> {
    let outer = vec![end_entity.to_vec()];
    match checking {
        AlternateChecking::Off => outer,
        AlternateChecking::OuterFirst => [outer, embedded_alternates(end_entity)].concat(),
        AlternateChecking::InnerFirst => [embedded_alternates(end_entity), outer].concat(),
    }
}

/// Whether a verifier tries the alternate certificates embedded in the certificate a peer sends,
/// and in what order. **Experimental**, as the `alternates` feature is.
///
/// The certificate sent is the outer one, and its alternates the inner ones. The first that
/// validates is accepted, and the rest are not looked at, so the order matters only for a peer
/// with more than one that would validate: it decides which path is found, and so which issuer,
/// serial number and policies the verifier's observer is given.
#[cfg(feature = "alternates")]
#[cfg_attr(docsrs, doc(cfg(feature = "alternates")))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlternateChecking {
    /// Alternates are ignored.
    #[default]
    Off,
    /// The certificate sent is tried, then each alternate. A peer that is accepted with alternates
    /// off is accepted in the same way.
    OuterFirst,
    /// Each alternate is tried, then the certificate sent. This suits an application that trusts
    /// both hierarchies and prefers the alternates', as in a migration to post-quantum
    /// certificates.
    InnerFirst,
}

/// What a verifier calls with the path it accepted for a peer and certval's results for it.
pub(crate) type Observer = Arc<dyn Fn(&CertificationPath, &CertificationPathResults) + Send + Sync>;

/// The environment and settings a verifier validates with.
#[derive(Clone)]
pub(crate) struct Verifier {
    pub(crate) pe: Arc<PkiEnvironment>,
    pub(crate) settings: CertificationPathSettings,
    pub(crate) schemes: Vec<SignatureScheme>,
    pub(crate) signature_budget: usize,
    pub(crate) observer: Option<Observer>,
    #[cfg(feature = "alternates")]
    pub(crate) alternate_checking: AlternateChecking,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Verifier");
        debug
            .field("trust_anchors", &self.pe.get_trust_anchors().len())
            .field("settings", &self.settings)
            .field("schemes", &self.schemes)
            .field("signature_budget", &self.signature_budget)
            .field("observer", &self.observer.is_some());
        #[cfg(feature = "alternates")]
        debug.field("alternate_checking", &self.alternate_checking);
        debug.finish()
    }
}

impl Verifier {
    /// Validates a path for the DER-encoded `certificate` under `settings`, then holds the
    /// certificate to what TLS asks of a peer's: not a CA's certificate, and an RSA key of the
    /// settings' minimum size. Returns the certificate, decoded, with the path accepted for it and
    /// certval's results for that path. Signature verifications are taken from `budget`.
    fn validate(
        &self,
        settings: &CertificationPathSettings,
        certificate: &[u8],
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
        budget: &mut SignatureBudget,
    ) -> certval::Result<(PDVCertificate, CertificationPath, CertificationPathResults)> {
        let target = PDVCertificate::try_from(certificate)?;
        let (path, results) = path::validate(
            &self.pe,
            settings,
            &target,
            intermediates,
            ocsp_response,
            budget,
        )?;
        check_end_entity(&self.pe, settings, &target)?;
        Ok((target, path, results))
    }

    /// [`Error::NoTrustAnchors`] when `pe` holds no trust anchor, since no certificate could then
    /// be accepted.
    pub(crate) fn new(
        pe: Arc<PkiEnvironment>,
        settings: CertificationPathSettings,
    ) -> Result<Self, Error> {
        if pe.get_trust_anchors().is_empty() {
            return Err(Error::NoTrustAnchors);
        }
        Ok(Self {
            pe,
            settings,
            schemes: signature::default_signature_schemes(),
            signature_budget: path::DEFAULT_SIGNATURE_BUDGET,
            observer: None,
            #[cfg(feature = "alternates")]
            alternate_checking: AlternateChecking::Off,
        })
    }

    /// The settings for one handshake: a copy in which the time of interest is `now`, `purpose` is
    /// required of the certificate, and digitalSignature is required of the certificate when it has
    /// a key usage extension. Everything else is as the application set it, revocation checking
    /// included, and whether extended key usages in CA certificates constrain the path, which RFC
    /// 5280 does not ask and certval leaves off unless told otherwise.
    pub(crate) fn settings_for(
        &self,
        now: UnixTime,
        purpose: ObjectIdentifier,
    ) -> Result<CertificationPathSettings, rustls::Error> {
        let mut settings = self.settings.clone();
        let time_of_interest = TimeOfInterest::from_unix_secs(now.as_secs())
            .map_err(|e| rustls::Error::General(format!("time of interest: {e}")))?;
        settings.set_time_of_interest(time_of_interest);
        settings.set_extended_key_usage_from_oid_set(BTreeSet::from([purpose]));
        // The peer signs the handshake (RFC 8446, section 4.4.2.2). certval requires key usage only
        // of a certificate that has the extension.
        let key_usage = settings.get_target_key_usage().unwrap_or_default();
        settings.set_target_key_usage(key_usage | KeyUsages::DigitalSignature);
        Ok(settings)
    }

    /// Validates the certificate a peer sent, or an alternate embedded in it when those are to be
    /// tried: the first that validates, in the order the application chose. Returns that
    /// certificate, decoded, with the path accepted for it and certval's results for that path.
    /// When none validates, the error is that of the certificate sent, whatever the order. All of
    /// them share one signature budget.
    pub(crate) fn validate_peer(
        &self,
        settings: &CertificationPathSettings,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
    ) -> certval::Result<(PDVCertificate, CertificationPath, CertificationPathResults)> {
        #[cfg(feature = "alternates")]
        let certificates = certificates_to_try(end_entity, self.alternate_checking);
        #[cfg(not(feature = "alternates"))]
        let certificates = [end_entity.as_ref()];

        let mut budget = SignatureBudget::new(self.signature_budget);
        // Replaced below, since the certificate sent is always among those tried.
        let mut end_entity_error = certval::Error::Unrecognized;
        for certificate in &certificates {
            match self.validate(
                settings,
                certificate,
                intermediates,
                ocsp_response,
                &mut budget,
            ) {
                Ok(validated) => return Ok(validated),
                Err(e) if **certificate == **end_entity => end_entity_error = e,
                Err(e) => debug!("alternate certificate rejected: {e}"),
            }
        }
        Err(end_entity_error)
    }

    /// Tells the observer, when there is one, of a peer accepted through `path`.
    pub(crate) fn observe(&self, path: &CertificationPath, results: &CertificationPathResults) {
        if let Some(observer) = &self.observer {
            observer(path, results);
        }
    }

    pub(crate) fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
        tls13: bool,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        signature::verify(&self.pe, &self.schemes, message, cert, dss, tls13)
    }
}

#[cfg(all(test, feature = "alternates"))]
#[path = "../tests/unit/verifier.rs"]
mod tests;
