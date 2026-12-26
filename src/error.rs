//! What a verifier reports, and how it reads as a rustls error.

use std::fmt;
use std::sync::Arc;

use log::warn;
use rustls::CertificateError;
use rustls::OtherError;

use certval::PathValidationStatus;

/// Why a certificate was refused. rustls reports a certificate error by kind, which says less than
/// certval does; when certval's status has no rustls counterpart, this is carried inside
/// `rustls::CertificateError::Other`, where `downcast_ref::<Error>()` finds it. Every refusal is
/// also logged at `warn` with certval's own error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// certval built no valid path, or refused the certificate: its error.
    Certval(certval::Error),
    /// There are no trust anchors: none were given, or the environment for a `ClientCertVerifier`
    /// holds none.
    NoTrustAnchors,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Certval(e) => write!(f, "certval: {e}"),
            Error::NoTrustAnchors => f.write_str("there are no trust anchors"),
        }
    }
}

impl std::error::Error for Error {}

/// Maps certval errors onto rustls errors. A status with no rustls counterpart is
/// carried whole, as [`Error::Certval`], in `CertificateError::Other`.
fn certificate_error(e: certval::Error) -> rustls::Error {
    use PathValidationStatus as S;
    let kind = match e {
        certval::Error::PathValidation(status) => match status {
            S::InvalidNotAfterDate => Some(CertificateError::Expired),
            S::InvalidNotBeforeDate => Some(CertificateError::NotValidYet),
            S::CertificateRevoked
            | S::CertificateRevokedEndEntity
            | S::CertificateRevokedIntermediateCa
            | S::CertificateOnHold => Some(CertificateError::Revoked),
            S::RevocationStatusNotDetermined => Some(CertificateError::UnknownRevocationStatus),
            S::NoPathsFound | S::MissingTrustAnchor | S::MissingCertificate => {
                Some(CertificateError::UnknownIssuer)
            }
            S::SignatureVerificationFailure => Some(CertificateError::BadSignature),
            S::UnprocessedCriticalExtension => Some(CertificateError::UnhandledCriticalExtension),
            S::InvalidKeyUsage => Some(CertificateError::InvalidPurpose),
            S::EncodingError => Some(CertificateError::BadEncoding),
            _ => None,
        },
        certval::Error::Asn1Error(_) => Some(CertificateError::BadEncoding),
        _ => None,
    };
    rustls::Error::InvalidCertificate(
        kind.unwrap_or_else(|| CertificateError::Other(OtherError(Arc::new(Error::Certval(e))))),
    )
}

/// Logs why a peer's certificate was refused, and gives the rustls error for it.
pub(crate) fn refused(e: certval::Error) -> rustls::Error {
    warn!("certificate refused: {e}");
    certificate_error(e)
}
