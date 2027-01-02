//! The signature schemes a verifier offers by default, in whatever features the crate is built with.
//! Unlike the handshake tests, these run with no features at all.

use rustls::SignatureScheme as S;

use certval_rustls::default_signature_schemes;

#[test]
fn default_schemes_are_those_of_the_enabled_software() {
    let schemes = default_signature_schemes();
    for (enabled, of_feature) in [
        (
            cfg!(feature = "rustcrypto"),
            vec![
                S::ECDSA_NISTP256_SHA256,
                S::ECDSA_NISTP384_SHA384,
                S::ECDSA_NISTP521_SHA512,
            ],
        ),
        (cfg!(feature = "eddsa"), vec![S::ED25519]),
        (
            cfg!(feature = "rsa"),
            vec![S::RSA_PSS_SHA256, S::RSA_PKCS1_SHA256],
        ),
        (cfg!(feature = "pqc"), vec![S::ML_DSA_65]),
    ] {
        for scheme in of_feature {
            assert_eq!(schemes.contains(&scheme), enabled, "{scheme:?}");
        }
    }
    assert_eq!(schemes.is_empty(), !cfg!(feature = "rustcrypto"));
}
