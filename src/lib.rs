#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]
// A panic while verifying is a denial of service, on input a peer chose, so this code returns
// errors rather than unwrapping.
#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

mod client;
mod environment;
mod error;
mod name;
mod path;
mod revocation;
mod server;
mod signature;
mod verifier;

pub use client::CertvalClientVerifier;
pub use environment::environment_from_trust_anchors;
pub use error::Error;
pub use path::DEFAULT_SIGNATURE_BUDGET;
pub use revocation::{set_revocation_checking, RevocationChecking, PS_REVOCATION_CHECKING};
pub use server::CertvalServerVerifier;
pub use signature::default_signature_schemes;
#[cfg(feature = "alternates")]
#[cfg_attr(docsrs, doc(cfg(feature = "alternates")))]
pub use verifier::AlternateChecking;

#[cfg(feature = "alternates")]
#[cfg_attr(docsrs, doc(cfg(feature = "alternates")))]
pub use alternate_certificates::{
    alternates, AlternateIssuerInfo, Alternates, OuterCertificateBinding,
    ALTERNATE_ISSUER_INFO_TYPE, ID_PE_OUTER_CERTIFICATE_BINDING, MAX_ALTERNATES,
};
