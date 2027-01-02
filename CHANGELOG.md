# Changelog

## 0.1.0-rc.1 - 2027-01-02

- `CertvalServerVerifier` and `CertvalClientVerifier` provide rustls certificate verifiers that
  build and validate paths with certval, check revocation with stapled OCSP responses and the
  environment's CRLs, and verify handshake signatures through the `PkiEnvironment`'s providers.
- `set_revocation_checking` prepares an environment and settings for a `RevocationChecking` level,
  which says whether a certificate without revocation data is rejected, puts the CRLs given in a
  CRL source on the environment, and, optionally, registers a revocation status cache.
- `with_observer` allows for a caller-specified function that is called with the path a peer was
  accepted through and certval's results for it.
- `CertvalClientVerifier` uses the names of the environment's issuing CAs or the names given to
  `with_root_hint_subjects` for the hint list sent to clients. A caller-supplied list that is
  oversized is rejected.
- `environment_from_trust_anchors` creates a `PkiEnvironment` and settings from provided trust
  anchors and a choice of revocation checking.
- `rustcrypto` feature, on by default, provides certval's software hashing and ECDSA verification.
  Without it, the application's providers verify everything and it names the signature schemes.
- `alternates` feature is off by default and experimental. `with_alternates`, on both verifiers,
  tries the alternate certificates embedded in the peer's certificate, per
  draft-davidben-lamps-turducken-certs-03, before or after that certificate as `AlternateChecking`
  says.
- `alternate-certificates` is a standalone crate that needs neither rustls nor certval. It rebuilds
  the alternates and says why any was left out. The `alternates` feature re-exports its items
  from this crate.
