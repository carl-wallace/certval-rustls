#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

mod client;
mod environment;
mod error;
mod name;
mod path;
mod server;
mod signature;
mod verifier;

pub use client::CertvalClientVerifier;
pub use environment::environment_from_trust_anchors;
pub use error::Error;
pub use path::DEFAULT_SIGNATURE_BUDGET;
pub use server::CertvalServerVerifier;
pub use signature::default_signature_schemes;
#[cfg(feature = "turducken")]
#[cfg_attr(docsrs, doc(cfg(feature = "turducken")))]
pub use turducken_alternates as turducken;
