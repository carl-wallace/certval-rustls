# Changelog

## 0.1.0-rc.1 (unreleased)

- `CertvalServerVerifier` and `CertvalClientVerifier`: rustls certificate verifiers that build and
  validate paths with certval, check revocation with stapled OCSP responses and supplied CRLs, and
  verify handshake signatures through the `PkiEnvironment`'s providers.
