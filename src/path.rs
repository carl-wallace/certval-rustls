//! Building and validating a path for a peer's certificate, with the certificates the peer sent.

use log::debug;
use rustls::pki_types::CertificateDer;

use const_oid::db::rfc5280::{ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_SUBJECT_KEY_IDENTIFIER};
use der::Decode;
use x509_cert::anchor::TrustAnchorChoice;

use crate::revocation::RevocationChecking;
use certval::{
    build_and_validate_local, validate_one_path_local, BuildOutcome, CertificationPath,
    CertificationPathResults, CertificationPathSettings, DeferDecodeSigned, ExtensionProcessing,
    PDVCertificate, PDVExtension, PDVTrustAnchorChoice, PathValidationStatus, PkiEnvironment,
    StapledRevocationData, Stapler, StopAt, TriedPath, PS_MAX_PATH_LENGTH_CONSTRAINT,
};

/// The signature verifications a verifier allows, unless told otherwise, while it seeks a path
/// through the certificates a peer sent.
pub const DEFAULT_SIGNATURE_BUDGET: usize = 100;

/// The signature verifications still allowed while a path is sought through a peer's certificates,
/// which the peer chooses and can shape to cost as many as it is given.
struct SignatureBudget {
    /// `None` once more was asked for than remained, so that something was left undone. A budget
    /// spent to the last verification with nothing rejected is `Some(0)`.
    remaining: Option<usize>,
}

impl SignatureBudget {
    fn new(verifications: usize) -> Self {
        Self {
            remaining: Some(verifications),
        }
    }

    /// Takes `verifications` from the budget. `false` when fewer remain, and from then on.
    fn take(&mut self, verifications: usize) -> bool {
        self.remaining = self
            .remaining
            .and_then(|remaining| remaining.checked_sub(verifications));
        self.remaining.is_some()
    }
}

/// The path that validated, taken out of `outcome`, with its results.
fn valid(outcome: &mut BuildOutcome) -> Option<(CertificationPath, CertificationPathResults)> {
    let valid = outcome
        .tried
        .iter()
        .position(|tried| tried.outcome.is_ok())?;
    let tried = outcome.tried.swap_remove(valid);
    Some((tried.path, tried.results))
}

/// A path that failed only for a revocation status `revocation` does not ask for, taken out of
/// `outcome`, with its results.
fn undetermined(
    outcome: &mut BuildOutcome,
    revocation: RevocationChecking,
) -> Option<(CertificationPath, CertificationPathResults)> {
    let tolerated = |tried: &TriedPath| {
        tried
            .outcome
            .is_err_and(|e| revocation.tolerates(e, &tried.results))
    };
    let undetermined = outcome.tried.iter().position(tolerated)?;
    let tried = outcome.tried.swap_remove(undetermined);
    Some((tried.path, tried.results))
}

/// Why `outcome` holds no valid path: that the target was rejected, the last path's failure, or the
/// builder's reason for finding none.
fn failure(outcome: &BuildOutcome) -> certval::Error {
    outcome
        .target_rejected
        .or_else(|| outcome.tried.last().and_then(|tried| tried.outcome.err()))
        // `Unrecognized` here is no certificate source answering, as when the environment has none.
        .or(outcome
            .no_paths
            .filter(|e| *e != certval::Error::Unrecognized))
        .unwrap_or(certval::Error::PathValidation(
            PathValidationStatus::NoPathsFound,
        ))
}

/// Whether `issuer`'s key verifies `cert`'s signature. An algorithm no verifier in `pe` implements
/// and a certificate whose signature does not decode are `false`, as a path through `issuer` would
/// not validate either.
fn signed_by(pe: &PkiEnvironment, cert: &PDVCertificate, issuer: &PDVCertificate) -> bool {
    let Ok(signed) = DeferDecodeSigned::from_der(cert.as_bytes()) else {
        return false;
    };
    pe.verify_signature_message(
        pe,
        &signed.tbs_field,
        &signed.signature,
        &signed.signature_algorithm,
        issuer.decoded().tbs_certificate().subject_public_key_info(),
    )
    .is_ok()
}

/// Whether `cert` names its issuer's key by an identifier other than `anchor`'s, so that `anchor`
/// was found for it by name alone and holds another key. `false` when either has no identifier.
fn key_identifiers_differ(cert: &PDVCertificate, anchor: &PDVTrustAnchorChoice) -> bool {
    let authority_key_identifier = match cert.get_extension(&ID_CE_AUTHORITY_KEY_IDENTIFIER) {
        Ok(Some(PDVExtension::AuthorityKeyIdentifier(authority))) => {
            authority.key_identifier.as_ref()
        }
        _ => None,
    };
    let anchor_key_identifier = match anchor.decoded() {
        TrustAnchorChoice::Certificate(_) => {
            match anchor.get_extension(&ID_CE_SUBJECT_KEY_IDENTIFIER) {
                Ok(Some(PDVExtension::SubjectKeyIdentifier(subject))) => Some(&subject.0),
                _ => None,
            }
        }
        TrustAnchorChoice::TaInfo(info) => Some(&info.key_id),
        _ => None,
    };
    match (authority_key_identifier, anchor_key_identifier) {
        (Some(named), Some(held)) => named.as_bytes() != held.as_bytes(),
        _ => false,
    }
}

/// Prepares the paths from `current` up to a trust anchor, following issuer names through
/// `candidates` and the `PkiEnvironment`'s intermediates. Where several certificates bear the
/// issuer's name, only one whose key verifies the certificate below it is followed; a sole one is
/// followed as it is, since validating the path verifies every signature in it. `chain` holds the
/// certificates above the target so far; each path found is pushed to `paths`. Each signature
/// verified to choose among issuers is taken from `budget`; the walk stops when none remain.
fn prepare_paths(
    pe: &PkiEnvironment,
    target: &PDVCertificate,
    current: &PDVCertificate,
    candidates: &[PDVCertificate],
    chain: &mut Vec<PDVCertificate>,
    paths: &mut Vec<CertificationPath>,
    budget: &mut SignatureBudget,
) {
    // An anchor is found by the issuer's name where none has the key identifier `current` names.
    // One with another identifier holds another key, as when a root is given a new key under its
    // old name, and no path is made to it: the issuer is sought among the certificates instead.
    let anchor = pe
        .get_trust_anchor_for_target(current)
        .ok()
        .filter(|anchor| !key_identifiers_differ(current, anchor));
    if let Some(anchor) = anchor {
        // The chain runs from the target's issuer upward; a path's intermediates run from the one
        // the anchor issued down.
        let intermediates = chain.iter().rev().cloned().collect();
        paths.push(CertificationPath::new(
            anchor.clone(),
            intermediates,
            target.clone(),
        ));
        return;
    }
    // No further than certval would accept a path: a longer one is rejected when validated.
    if chain.len() >= usize::from(PS_MAX_PATH_LENGTH_CONSTRAINT) {
        return;
    }
    let issuer = current.decoded().tbs_certificate().issuer();
    let from_candidates = candidates
        .iter()
        .filter(|c| c.decoded().tbs_certificate().subject() == issuer);
    let from_environment = pe.get_cert_by_name(issuer);
    // Compared by encoding: `PDVCertificate` equality also takes in where a certificate came from,
    // so one the peer sent would differ from the environment's copy of it.
    let mut issuers: Vec<&PDVCertificate> = vec![];
    for next in from_candidates.chain(from_environment) {
        let same = |c: &PDVCertificate| c.as_bytes() == next.as_bytes();
        if !same(target) && !chain.iter().any(same) && !issuers.iter().any(|c| same(c)) {
            issuers.push(next);
        }
    }
    let sole_issuer = issuers.len() == 1;
    for next in issuers {
        if !sole_issuer {
            if !budget.take(1) {
                debug!("path preparation stopped: the signature budget is spent");
                return;
            }
            if !signed_by(pe, current, next) {
                continue;
            }
        }
        chain.push(next.clone());
        prepare_paths(pe, target, next, candidates, chain, paths, budget);
        chain.pop();
    }
}

/// Builds and validates a path for `target` under `settings`, which carry the time of interest.
///
/// The environment's own sources are tried first, with certval's `build_and_validate_local`. When
/// they yield no valid path, paths are prepared through `intermediates`, the certificates the peer
/// sent, together with the environment's, and validated with the environment as it is: nothing the
/// peer sent is added to it. An intermediate that does not decode is passed over.
///
/// Revocation is checked as `settings` ask, with what is at hand: the stapled `ocsp_response` when
/// there is one, and whatever the environment's CRL sources and caches hold. Nothing is fetched. A
/// path that fails only because a status could not be determined is accepted where the
/// [`RevocationChecking`] stored in `settings` allows it.
///
/// The paths through `intermediates` may cost `signature_budget` signature verifications between
/// them: one for each issuer examined where several bear a name, and one for each certificate of a
/// path validated, charged before it is validated. When that is spent with no valid path found,
/// the error is `ProcessingLimitExceeded`. The first attempt, through the environment's own
/// sources, is not counted, nor are the signatures on revocation data.
///
/// Returns the path that was accepted and the results certval left for it.
pub(crate) fn validate(
    pe: &PkiEnvironment,
    settings: &CertificationPathSettings,
    target: &PDVCertificate,
    intermediates: &[CertificateDer<'_>],
    ocsp_response: &[u8],
    signature_budget: usize,
) -> certval::Result<(CertificationPath, CertificationPathResults)> {
    let revocation = RevocationChecking::from_settings(settings);
    let ocsp_responses: Vec<Vec<u8>> = match ocsp_response.is_empty() {
        true => vec![],
        false => vec![ocsp_response.to_vec()],
    };
    let mut stapler =
        StapledRevocationData::new(&[], &ocsp_responses, settings.get_time_of_interest());

    let mut outcome =
        build_and_validate_local(pe, settings, target, StopAt::FirstValid, &mut stapler);
    // The target itself was rejected, as when it is not valid at the handshake's time: no path was
    // tried, and none through the peer's certificates could do better.
    if let Some(e) = outcome.target_rejected {
        return Err(e);
    }
    if let Some(accepted) = valid(&mut outcome) {
        return Ok(accepted);
    }
    if let Some(accepted) = undetermined(&mut outcome, revocation) {
        debug!("path accepted with revocation status not determined");
        return Ok(accepted);
    }
    let mut last_failure = failure(&outcome);

    let candidates: Vec<PDVCertificate> = intermediates
        .iter()
        .filter_map(|der| match PDVCertificate::try_from(der.as_ref()) {
            Ok(cert) => Some(cert),
            Err(e) => {
                debug!("passing over a certificate the peer sent: {e}");
                None
            }
        })
        .collect();
    let mut prepared = vec![];
    let mut budget = SignatureBudget::new(signature_budget);
    prepare_paths(
        pe,
        target,
        target,
        &candidates,
        &mut vec![],
        &mut prepared,
        &mut budget,
    );
    for mut path in prepared {
        if !budget.take(path.intermediates.len() + 1) {
            break;
        }
        stapler.staple(&mut path);
        let (_, results, outcome) = validate_one_path_local(pe, settings, &path);
        match outcome {
            Ok(()) => return Ok((path, results)),
            Err(e) if revocation.tolerates(e, &results) => {
                debug!("path accepted with revocation status not determined");
                return Ok((path, results));
            }
            Err(e) => last_failure = e,
        }
    }
    if budget.remaining.is_none() {
        debug!("no valid path found within {signature_budget} signature verifications");
        return Err(certval::Error::PathValidation(
            PathValidationStatus::ProcessingLimitExceeded,
        ));
    }
    Err(last_failure)
}
