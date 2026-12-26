//! Making a `PkiEnvironment` from trust anchors alone.

use crate::error::Error;
use certval::CertFile;
use certval::CertSource;
use certval::CertVector;
use certval::CertificationPathSettings;
use certval::PDVTrustAnchorChoice;
use certval::PkiEnvironment;
use certval::TaSource;

/// A `PkiEnvironment` that trusts `trust_anchors`, each a DER-encoded certificate or RFC 5914
/// `TrustAnchorChoice`, with certval's software to verify signatures and no intermediates of its
/// own: paths go through the ones the peer sends. It is returned unshared, so that an application
/// can register more on it, such as a CRL source or another cryptographic provider, before handing
/// it to a verifier.
///
/// An anchor that does not decode is an error, as is having none.
///
/// ```
/// use std::sync::Arc;
///
/// use certval::CertificationPathSettings;
/// use certval_rustls::{environment_from_trust_anchors, CertvalServerVerifier};
///
/// # fn example(root_der: Vec<u8>) -> Result<(), certval_rustls::Error> {
/// let pe = environment_from_trust_anchors([root_der])?;
/// let verifier = CertvalServerVerifier::new(Arc::new(pe), CertificationPathSettings::default());
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
pub fn environment_from_trust_anchors<I>(trust_anchors: I) -> Result<PkiEnvironment, Error>
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let mut anchors = TaSource::new();
    for (i, anchor) in trust_anchors.into_iter().enumerate() {
        let der = anchor.as_ref();
        // `TaSource` passes over an anchor that does not decode.
        PDVTrustAnchorChoice::try_from(der).map_err(|e| Error::Certval(e.into()))?;
        anchors.push(CertFile {
            filename: format!("trust anchor {i}"),
            bytes: der.to_vec(),
        });
    }
    if anchors.is_empty() {
        return Err(Error::NoTrustAnchors);
    }
    anchors.initialize().map_err(Error::Certval)?;

    let mut intermediates = CertSource::new();
    intermediates
        .initialize(&CertificationPathSettings::default())
        .map_err(Error::Certval)?;

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(anchors));
    pe.set_certificate_source(intermediates);
    Ok(pe)
}
