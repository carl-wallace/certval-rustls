# Changelog

## 0.1.0-rc.1 (unreleased)

- `CertvalServerVerifier` and `CertvalClientVerifier`: rustls certificate verifiers that build and
  validate paths with certval, check revocation with stapled OCSP responses and supplied CRLs, and
  verify handshake signatures through the `PkiEnvironment`'s providers.
- `environment_from_trust_anchors`: a `PkiEnvironment` made from trust anchors alone.
- `turducken` feature, off by default and experimental: `turducken::alternates` rebuilds the
  alternate certificates embedded in an end entity certificate, per
  draft-davidben-lamps-turducken-certs-03, and
  `CertvalServerVerifier::with_alternates` has a verifier try them when a server's certificate has no
  valid path.
