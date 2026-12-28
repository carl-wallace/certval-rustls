//! How much revocation checking an application asks of its verifiers.

use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use x509_cert::certificate::Raw;
use x509_cert::crl::CertificateList;

use crate::error::Error;
use certval::{
    CertificationPathProcessingTypes, CertificationPathResults, CertificationPathSettings,
    MemoryCrlSource, PathValidationStatus, PkiEnvironment, RevocationCache, RevocationSource,
};

/// The key under which [`set_revocation_checking`] stores a [`RevocationChecking`] in a
/// `CertificationPathSettings`, as a string that names the level. A verifier reads it at each
/// handshake.
pub const PS_REVOCATION_CHECKING: &str = "certvalRustlsRevocationChecking";

/// How a verifier checks revocation, set with [`set_revocation_checking`] on the environment and
/// settings a verifier is made from.
///
/// At every level but [`Off`](Self::Off), revocation is checked with what is at hand: the OCSP
/// response a server stapled, and what the environment's CRL sources and caches hold. A
/// certificate any of those says is revoked is rejected. The levels differ in what happens to a
/// certificate none of them covers, which includes one whose only CRL has expired.
///
/// Nothing is fetched at any level. rustls calls a verifier from inside the handshake, through
/// traits that are synchronous, and certval's retrieval of CRLs and OCSP responses is
/// asynchronous. An application that wants fetched revocation data fetches it outside the
/// handshake and puts it in a CRL source of the `PkiEnvironment`, where every level finds it.
///
/// Settings that no level was stored in are certval's own: `set_check_revocation_status` alone
/// decides, and a certificate without revocation data is rejected when it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RevocationChecking {
    /// The status of every certificate in the path must be determined. A certificate without
    /// revocation data is rejected, with `UnknownRevocationStatus`.
    Required,
    /// The status of the peer's own certificate must be determined; a CA's certificate without
    /// revocation data is accepted. This suits a client of servers that staple, since rustls
    /// passes on a stapled response for the server's certificate only. A client's certificate
    /// arrives with no stapled response, so its status must come from a CRL.
    RequiredForEndEntity,
    /// A certificate without revocation data is accepted.
    WhenAvailable,
    /// Revocation is not checked.
    Off,
}

impl RevocationChecking {
    /// The name a level is stored under.
    fn name(self) -> &'static str {
        match self {
            RevocationChecking::Required => "Required",
            RevocationChecking::RequiredForEndEntity => "RequiredForEndEntity",
            RevocationChecking::WhenAvailable => "WhenAvailable",
            RevocationChecking::Off => "Off",
        }
    }

    /// The level stored in `settings`. Where there is none, or one this build does not know,
    /// `Required`: certval's own rule, under which no undetermined status is accepted.
    pub(crate) fn from_settings(settings: &CertificationPathSettings) -> Self {
        let levels = [
            RevocationChecking::RequiredForEndEntity,
            RevocationChecking::WhenAvailable,
            RevocationChecking::Off,
        ];
        match settings.0.get(PS_REVOCATION_CHECKING) {
            Some(CertificationPathProcessingTypes::String(name)) => levels
                .into_iter()
                .find(|level| level.name() == name)
                .unwrap_or(RevocationChecking::Required),
            _ => RevocationChecking::Required,
        }
    }

    /// Whether a path that failed with `e` and left `results` is accepted all the same: one that
    /// failed only because the status of a certificate could not be determined, at a level that
    /// does not ask for that certificate's status.
    pub(crate) fn tolerates(self, e: certval::Error, results: &CertificationPathResults) -> bool {
        if e != certval::Error::PathValidation(PathValidationStatus::RevocationStatusNotDetermined)
        {
            return false;
        }
        match self {
            RevocationChecking::WhenAvailable | RevocationChecking::Off => true,
            // certval records what settled each certificate's status, the target's last.
            RevocationChecking::RequiredForEndEntity => results
                .get_revocation_source()
                .and_then(|sources| sources.last().copied())
                .is_some_and(|source| source != RevocationSource::None),
            RevocationChecking::Required => false,
        }
    }
}

/// Prepares `pe` and `settings` for verifiers that check revocation as `revocation` says. Call it
/// before the environment is shared with a verifier.
///
/// `settings` are told whether to check revocation at all, and the level is stored in them under
/// [`PS_REVOCATION_CHECKING`]. Changing `set_check_revocation_status` afterwards undoes the first.
///
/// `crls`, each DER-encoded, are put in a `MemoryCrlSource` registered on `pe`, which is returned
/// so that newer CRLs can be added to it while the verifiers are in use. With no CRLs, `&[]`,
/// no source is registered and `None` is returned. A `MemoryCrlSource` suits a handful of CRLs.
/// An application with many, or large ones, passes none here and registers a source made for
/// that on the environment, such as certval's `CrlSourceFolders`.
///
/// With `cache_statuses_for`, a `RevocationCache` is registered on `pe`, so that a status once
/// determined is not worked out again at each handshake, which otherwise means reading the CRL
/// and verifying its signature again. A status is kept until the `nextUpdate` of the CRL or OCSP
/// response it came from, or for the duration given counted from that data's `thisUpdate` when
/// that ends sooner; a duration of zero sets no such bound. While a status is kept, a newer CRL
/// is not consulted for that certificate, so the duration is best set near the interval at which
/// the CA issues CRLs. It is written to `settings` with `set_revocation_cache_lifetime`, unless
/// they already hold a shorter one. With `None`, no cache is registered and nothing is kept.
///
/// With [`RevocationChecking::Off`], nothing is registered on `pe`.
///
/// A CRL that does not decode is an error.
///
/// ```
/// use std::sync::Arc;
///
/// use certval::{CertificationPathSettings, PkiEnvironment};
/// use certval_rustls::{set_revocation_checking, CertvalServerVerifier, RevocationChecking};
///
/// // `pe` is an environment the application built, with its trust anchors and intermediates.
/// # fn example(mut pe: PkiEnvironment, crls: Vec<Vec<u8>>) -> Result<(), certval_rustls::Error> {
/// let mut settings = CertificationPathSettings::default();
/// set_revocation_checking(
///     &mut pe,
///     &mut settings,
///     RevocationChecking::WhenAvailable,
///     &crls,
///     None,
/// )?;
/// let verifier = CertvalServerVerifier::new(Arc::new(pe), settings)?;
/// # let _ = verifier;
/// # Ok(())
/// # }
/// ```
pub fn set_revocation_checking(
    pe: &mut PkiEnvironment,
    settings: &mut CertificationPathSettings,
    revocation: RevocationChecking,
    crls: &[Vec<u8>],
    cache_statuses_for: Option<Duration>,
) -> Result<Option<Arc<MemoryCrlSource>>, Error> {
    let source = Arc::new(MemoryCrlSource::new());
    for der in crls {
        // `MemoryCrlSource` says only whether a CRL was taken.
        CertificateList::<Raw>::from_der(der).map_err(|e| Error::Certval(e.into()))?;
        if !source.add(der) {
            return Err(Error::Certval(certval::Error::Unrecognized));
        }
    }
    settings.set_check_revocation_status(revocation != RevocationChecking::Off);
    settings.0.insert(
        PS_REVOCATION_CHECKING.to_string(),
        CertificationPathProcessingTypes::String(revocation.name().to_string()),
    );
    if revocation == RevocationChecking::Off {
        return Ok(None);
    }
    if let Some(lifetime) = cache_statuses_for {
        // Zero is no bound, so the shorter of two lifetimes is the other when one is zero.
        let held = settings.get_revocation_cache_lifetime();
        if held.is_zero() || (!lifetime.is_zero() && lifetime < held) {
            settings.set_revocation_cache_lifetime(lifetime);
        }
        pe.add_revocation_cache(Box::new(RevocationCache::new()));
    }
    if source.is_empty() {
        return Ok(None);
    }
    pe.add_crl_source(Box::new(source.clone()));
    Ok(Some(source))
}
