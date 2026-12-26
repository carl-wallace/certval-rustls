//! What the server's and the client's verifier share.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::UnixTime;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;

use const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;
use const_oid::db::rfc5280::ID_CE_EXT_KEY_USAGE;
use const_oid::db::rfc5912::ID_RSASSA_PSS;
use const_oid::db::rfc5912::RSA_ENCRYPTION;
use der::asn1::ObjectIdentifier;
use der::Decode;
use pkcs1::RsaPublicKeyRef;
use x509_cert::ext::pkix::KeyUsages;

use crate::path;
use crate::signature;
use certval::CertificationPathSettings;
use certval::ExtensionProcessing;
use certval::PDVCertificate;
use certval::PDVExtension;
use certval::PathValidationStatus;
use certval::PkiEnvironment;
use certval::TimeOfInterest;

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
/// - it is not a CA's certificate;
/// - it has an extended key usage extension that names `purpose`. certval has already refused one
///   whose extension lacks it; this refuses one without the extension.
///
/// A certificate that is itself a trust anchor is held to the first only, since the application
/// chose to trust it as it is.
fn check_end_entity(
    pe: &PkiEnvironment,
    settings: &CertificationPathSettings,
    target: &PDVCertificate,
    purpose: ObjectIdentifier,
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
    match target.get_extension(&ID_CE_EXT_KEY_USAGE)? {
        Some(PDVExtension::ExtendedKeyUsage(purposes)) if purposes.0.contains(&purpose) => Ok(()),
        _ => Err(certval::Error::PathValidation(
            PathValidationStatus::InvalidKeyUsage,
        )),
    }
}

/// The environment, settings and revocation data a verifier validates with.
#[derive(Clone)]
pub(crate) struct Verifier {
    pub(crate) pe: Arc<PkiEnvironment>,
    pub(crate) settings: CertificationPathSettings,
    pub(crate) crls: Vec<Vec<u8>>,
    pub(crate) schemes: Vec<SignatureScheme>,
    pub(crate) signature_budget: usize,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("trust_anchors", &self.pe.get_trust_anchors().len())
            .field("settings", &self.settings)
            .field("crls", &self.crls.len())
            .field("schemes", &self.schemes)
            .field("signature_budget", &self.signature_budget)
            .finish()
    }
}

impl Verifier {
    pub(crate) fn new(pe: Arc<PkiEnvironment>, settings: CertificationPathSettings) -> Self {
        Self {
            pe,
            settings,
            crls: vec![],
            schemes: signature::default_signature_schemes(),
            signature_budget: path::DEFAULT_SIGNATURE_BUDGET,
        }
    }

    /// The settings for one handshake: a copy in which the time of interest is `now`, `purpose` is
    /// required of the certificate and permitted across the path, and digitalSignature is required
    /// of the certificate when it has a key usage extension. Everything else, revocation checking
    /// included, is as the application set it.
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
        settings.set_extended_key_usage_path(true);
        // The peer signs the handshake (RFC 8446, section 4.4.2.2). certval requires key usage only
        // of a certificate that has the extension.
        let key_usage = settings.get_target_key_usage().unwrap_or_default();
        settings.set_target_key_usage(key_usage | KeyUsages::DigitalSignature);
        Ok(settings)
    }

    /// Validates a path for the DER-encoded `certificate` under `settings`, then holds the
    /// certificate to what TLS asks of a peer's: an extended key usage extension that names
    /// `purpose`, not a CA's certificate, and an RSA key of the settings' minimum size. Returns the
    /// certificate, decoded.
    pub(crate) fn validate(
        &self,
        settings: &CertificationPathSettings,
        purpose: ObjectIdentifier,
        certificate: &[u8],
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
    ) -> certval::Result<PDVCertificate> {
        let target = path::pdv_certificate(certificate)?;
        path::validate(
            &self.pe,
            settings,
            &target,
            intermediates,
            &self.crls,
            ocsp_response,
            self.signature_budget,
        )?;
        check_end_entity(&self.pe, settings, &target, purpose)?;
        Ok(target)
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
