//! What the server's and the client's verifier share.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use log::warn;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::UnixTime;
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;

use der::asn1::ObjectIdentifier;
use x509_cert::ext::pkix::KeyUsages;

use crate::error::certificate_error;
use crate::path;
use crate::signature;
use certval::CertificationPathSettings;
use certval::PDVCertificate;
use certval::PkiEnvironment;
use certval::TimeOfInterest;

/// The environment, settings and revocation data a verifier validates with.
#[derive(Clone)]
pub(crate) struct Verifier {
    pub(crate) pe: Arc<PkiEnvironment>,
    pub(crate) settings: CertificationPathSettings,
    pub(crate) crls: Vec<Vec<u8>>,
    pub(crate) schemes: Vec<SignatureScheme>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("trust_anchors", &self.pe.get_trust_anchors().len())
            .field("settings", &self.settings)
            .field("crls", &self.crls.len())
            .field("schemes", &self.schemes)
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
        }
    }

    /// Validates a path for `end_entity` as of `now`, under a copy of the settings in which the
    /// time of interest is `now`, `purpose` is required of the certificate and permitted across the
    /// path, and digitalSignature is required of the certificate when it has a key usage extension.
    /// Everything else, revocation checking included, is as the application set it. Returns
    /// the certificate, decoded.
    pub(crate) fn validate(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        ocsp_response: &[u8],
        now: UnixTime,
        purpose: ObjectIdentifier,
    ) -> Result<PDVCertificate, rustls::Error> {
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
        let refused = |e| {
            warn!("certificate refused: {e}");
            certificate_error(e)
        };
        let target = path::pdv_certificate(end_entity.as_ref()).map_err(refused)?;
        path::validate(
            &self.pe,
            &settings,
            &target,
            intermediates,
            &self.crls,
            ocsp_response,
        )
        .map_err(refused)?;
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
