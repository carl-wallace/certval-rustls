//! Building and validating a path for a peer's certificate, with the certificates the peer sent.

use log::debug;
use rustls::pki_types::CertificateDer;

use der::Decode;

use certval::build_and_validate_local;
use certval::validate_one_path_local;
use certval::BuildOutcome;
use certval::CertificationPath;
use certval::CertificationPathResults;
use certval::CertificationPathSettings;
use certval::DeferDecodeSigned;
use certval::ExtensionProcessing;
use certval::PDVCertificate;
use certval::PathValidationStatus;
use certval::PkiEnvironment;
use certval::StapledRevocationData;
use certval::Stapler;
use certval::StopAt;
use certval::EXTS_OF_INTEREST;

/// The most issuer candidates examined while preparing paths through a peer's certificates.
const MAX_PREPARED_CANDIDATES: usize = 64;

/// The longest chain of intermediates path preparation follows.
const MAX_PREPARED_INTERMEDIATES: usize = 8;

/// Decodes the certificate in `der` and parses the extensions path validation reads.
pub(crate) fn pdv_certificate(der: &[u8]) -> certval::Result<PDVCertificate> {
    let mut cert = PDVCertificate::try_from(der)?;
    cert.parse_extensions(EXTS_OF_INTEREST);
    Ok(cert)
}

/// Why `outcome` holds no valid path: that the target was refused, the last path's failure, or the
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

/// Prepares the paths from `current` up to a trust anchor, following issuer names through
/// `candidates` and the `PkiEnvironment`'s intermediates. Where several certificates bear the
/// issuer's name, only one whose key verifies the certificate below it is followed; a sole one is
/// followed as it is, since validating the path verifies every signature in it. `chain` holds the
/// certificates above the target so far; each path found is pushed to `paths`. `budget` is the
/// number of candidates still to be examined; the walk stops when it reaches zero.
fn prepare_paths(
    pe: &PkiEnvironment,
    target: &PDVCertificate,
    current: &PDVCertificate,
    candidates: &[PDVCertificate],
    chain: &mut Vec<PDVCertificate>,
    paths: &mut Vec<CertificationPath>,
    budget: &mut usize,
) {
    if let Ok(anchor) = pe.get_trust_anchor_for_target(current) {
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
    if chain.len() == MAX_PREPARED_INTERMEDIATES {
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
        if *budget == 0 {
            debug!("path preparation stopped after {MAX_PREPARED_CANDIDATES} issuer candidates");
            return;
        }
        *budget -= 1;
        if !sole_issuer && !signed_by(pe, current, next) {
            continue;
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
/// Revocation is checked as `settings` ask, with what is at hand: `crls`, the stapled
/// `ocsp_response` when there is one, and whatever the environment's CRL sources and caches hold.
/// Nothing is fetched.
pub(crate) fn validate(
    pe: &PkiEnvironment,
    settings: &CertificationPathSettings,
    target: &PDVCertificate,
    intermediates: &[CertificateDer<'_>],
    crls: &[Vec<u8>],
    ocsp_response: &[u8],
) -> certval::Result<CertificationPathResults> {
    let ocsp_responses: Vec<Vec<u8>> = match ocsp_response.is_empty() {
        true => vec![],
        false => vec![ocsp_response.to_vec()],
    };
    let mut stapler =
        StapledRevocationData::new(crls, &ocsp_responses, settings.get_time_of_interest());

    let outcome = build_and_validate_local(pe, settings, target, StopAt::FirstValid, &mut stapler);
    if let Some(valid) = outcome.valid_path() {
        return Ok(valid.results.clone());
    }
    if let Some(e) = outcome.target_rejected {
        return Err(e);
    }
    let mut last_failure = failure(&outcome);

    let candidates: Vec<PDVCertificate> = intermediates
        .iter()
        .filter_map(|der| match pdv_certificate(der.as_ref()) {
            Ok(cert) => Some(cert),
            Err(e) => {
                debug!("passing over a certificate the peer sent: {e}");
                None
            }
        })
        .collect();
    let mut prepared = vec![];
    let mut budget = MAX_PREPARED_CANDIDATES;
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
        stapler.staple(&mut path);
        let (_, results, outcome) = validate_one_path_local(pe, settings, &path);
        match outcome {
            Ok(()) => return Ok(results),
            Err(e) => last_failure = e,
        }
    }
    Err(last_failure)
}
