//! Matching the name a client connected to against a server's certificate.

use rustls::pki_types::IpAddr;
use rustls::pki_types::ServerName;

use const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME;
use x509_cert::ext::pkix::name::GeneralName;

use certval::ExtensionProcessing;
use certval::PDVCertificate;
use certval::PDVExtension;

/// Whether the dNSName `presented` in a certificate covers `reference`, the name connected to,
/// which rustls has checked to be a well-formed DNS name. Case is ignored, and so is a trailing
/// period on `reference`. A wildcard is honored only as the whole of the leftmost label, stands for
/// exactly one label, and must be followed by at least two.
fn dns_name_matches(presented: &str, reference: &str) -> bool {
    let reference = reference.strip_suffix('.').unwrap_or(reference);
    let Some(parent) = presented.strip_prefix("*.") else {
        return presented.eq_ignore_ascii_case(reference);
    };
    // The reference is well formed, so a parent equal to the rest of it is too.
    parent.contains('.')
        && reference
            .split_once('.')
            .is_some_and(|(_, rest)| parent.eq_ignore_ascii_case(rest))
}

/// Whether `cert`, whose extensions have been parsed, is a certificate for `server_name`: whether
/// one of its subject alternative names is that DNS name or that IP address. A name of one form
/// never matches the other, and the subject's common name is not consulted.
pub(crate) fn is_valid_for(cert: &PDVCertificate, server_name: &ServerName<'_>) -> bool {
    let Ok(Some(PDVExtension::SubjectAltName(san))) = cert.get_extension(&ID_CE_SUBJECT_ALT_NAME)
    else {
        return false;
    };
    san.0.iter().any(|name| match (name, server_name) {
        (GeneralName::DnsName(presented), ServerName::DnsName(reference)) => {
            dns_name_matches(presented.as_str(), reference.as_ref())
        }
        (GeneralName::IpAddress(presented), ServerName::IpAddress(IpAddr::V4(reference))) => {
            presented.as_bytes() == reference.as_ref().as_slice()
        }
        (GeneralName::IpAddress(presented), ServerName::IpAddress(IpAddr::V6(reference))) => {
            presented.as_bytes() == reference.as_ref().as_slice()
        }
        _ => false,
    })
}

#[cfg(test)]
#[path = "../tests/unit/name.rs"]
mod tests;
