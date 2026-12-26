#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]

mod client;
mod error;
mod name;
mod path;
mod server;
mod signature;
mod verifier;

pub use client::CertvalClientVerifier;
pub use error::Error;
pub use server::CertvalServerVerifier;
pub use signature::default_signature_schemes;
