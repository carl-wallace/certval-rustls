//! The order in which a peer's certificate and its alternates are tried.

use rustls::pki_types::CertificateDer;

use super::{certificates_to_try, AlternateChecking};
use alternate_certificates::alternates;

/// A certificate that carries two alternates, in turn.
const TWO_ALTERNATES: &[u8] =
    include_bytes!("../examples/turducken/openssl-34225-chain/good-first-cert.der");

#[test]
fn the_setting_puts_the_outer_certificate_first_or_last() {
    let inner = alternates(TWO_ALTERNATES).certificates;
    let [first, second] = inner.as_slice() else {
        panic!("{} alternates", inner.len());
    };
    assert_ne!(first, second);

    let end_entity = CertificateDer::from(TWO_ALTERNATES);
    assert_eq!(
        certificates_to_try(&end_entity, AlternateChecking::Off),
        [TWO_ALTERNATES]
    );
    assert_eq!(
        certificates_to_try(&end_entity, AlternateChecking::OuterFirst),
        [TWO_ALTERNATES, first, second]
    );
    assert_eq!(
        certificates_to_try(&end_entity, AlternateChecking::InnerFirst),
        [first, second, TWO_ALTERNATES]
    );
}
