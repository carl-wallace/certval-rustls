//! Making a `PkiEnvironment` and settings from trust anchors alone.

use std::time::Duration;

use crate::error::Error;
use crate::revocation::{set_revocation_checking, RevocationChecking};
use certval::{
    CertFile, CertSource, CertVector, CertificationPathSettings, PDVTrustAnchorChoice,
    PkiEnvironment, TaSource,
};

/// A `PkiEnvironment` and `CertificationPathSettings` for a verifier, made in one step from what an
/// application with no environment of its own has at hand.
///
/// The environment trusts `trust_anchors`, each a DER-encoded certificate or RFC 5914
/// `TrustAnchorChoice`, with certval's software to verify signatures and no intermediates of its
/// own: paths go through the ones the peer sends. The settings are certval's defaults. Both are
/// then prepared for `revocation`, with `crls` and `cache_statuses_for`, as
/// [`set_revocation_checking`] describes.
///
/// Both are returned unshared, so that an application can still adjust the settings or register
/// another cryptographic provider before handing them to a verifier. An application that builds
/// its environment some other way, or wants to add CRLs while its verifiers are in use, calls
/// [`set_revocation_checking`] itself.
///
/// An anchor or CRL that does not decode is an error, as is having no anchors.
///
/// ```
/// use std::sync::Arc;
///
/// use certval_rustls::{environment_from_trust_anchors, CertvalServerVerifier, RevocationChecking};
///
/// # fn example(root_der: Vec<u8>, crls: Vec<Vec<u8>>) -> Result<(), certval_rustls::Error> {
/// let (pe, settings) = environment_from_trust_anchors(
///     [root_der],
///     RevocationChecking::WhenAvailable,
///     &crls,
///     None,
/// )?;
/// let verifier = CertvalServerVerifier::new(Arc::new(pe), settings)?;
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
pub fn environment_from_trust_anchors<I>(
    trust_anchors: I,
    revocation: RevocationChecking,
    crls: &[Vec<u8>],
    cache_statuses_for: Option<Duration>,
) -> Result<(PkiEnvironment, CertificationPathSettings), Error>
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

    let mut settings = CertificationPathSettings::default();
    set_revocation_checking(&mut pe, &mut settings, revocation, crls, cache_statuses_for)?;
    Ok((pe, settings))
}
