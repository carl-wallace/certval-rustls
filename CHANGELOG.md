# Changelog

## 0.1.0-rc.1 (unreleased)

- `CertvalServerVerifier` and `CertvalClientVerifier`: rustls certificate verifiers that build and
  validate paths with certval, check revocation with stapled OCSP responses and supplied CRLs, and
  verify handshake signatures through the `PkiEnvironment`'s providers.
- `environment_from_trust_anchors`: a `PkiEnvironment` made from trust anchors alone.
- `turducken` feature, off by default and experimental: `CertvalServerVerifier::with_alternates` has a
  verifier try the alternate certificates embedded in a server's certificate, per
  draft-davidben-lamps-turducken-certs-03, when that certificate has no valid path.
- `turducken-alternates`, a crate of its own that needs neither rustls nor certval, rebuilds the
  alternates and says why any was left out. The `turducken` feature re-exports it as `turducken`.
