# certval-rustls

Certificate verifiers for [rustls](https://github.com/rustls/rustls) backed by
[certval](https://github.com/carl-wallace/rust-pki): a `ServerCertVerifier` for the server's
certificate in a client, and a `ClientCertVerifier` for client certificates in a server.

rustls verifies certificates with webpki by default, which suits the Web PKI. certval is an
RFC 5280 path builder and validator, and a verifier made from it brings what PKIs outside the Web
PKI rely on: certificate policies and policy mappings, name constraints of every name form, trust
anchor constraints (RFC 5937), cross-certified and bridged hierarchies with more than one path to
try, and the application's own choice of cryptographic providers.

## What a verifier does

- Builds a path from the peer's certificate to a trust anchor of the `PkiEnvironment`, through the
  environment's own intermediates or the ones the peer sent, and validates it under the
  `CertificationPathSettings` given. Nothing the peer sent is added to the environment.
- Replaces the settings' time of interest with the handshake's time, and requires
  `id-kp-serverAuth` or `id-kp-clientAuth` of the certificate and permits it across the path. The
  peer's certificate must have the extended key usage extension; one without it is refused.
- Refuses a CA's certificate presented as the peer's own, and a peer's RSA key shorter than the
  settings' minimum RSA modulus (2048 bits by default). A certificate that is itself a trust
  anchor is exempt from this and the extended key usage rule, but not from the key size.
- Requires digitalSignature of the peer's certificate when it has a key usage extension, beside any
  key usage the settings ask for, since the peer signs the handshake.
- In a client, matches the server's name against the certificate's subject alternative names:
  DNS names, with a wildcard only as the whole leftmost label, and IP addresses. The subject's
  common name is not consulted.
- Spends at most a budget of signature verifications, 100 unless set with `with_signature_budget`,
  on the certificates the peer sent, since the peer chooses them.
- Verifies signatures, on certificates and on the handshake, through the environment's registered
  providers. The rustls `CryptoProvider` the application chose does the rest of the handshake.

[`environment_from_trust_anchors`] makes a `PkiEnvironment` from trust anchors alone, for an
application that has no intermediates of its own to add.

The main types, [`CertvalServerVerifier`] and [`CertvalClientVerifier`], each carry an example.

## Revocation

Verification happens inside the handshake, which does not wait, so nothing is fetched. With
`set_check_revocation_status(true)`, which is certval's default, revocation is checked with what is
at hand:

- the OCSP response the server stapled, in a client, which rustls passes on for the server's own
  certificate only;
- CRLs passed to a verifier's `with_crls`;
- what the environment's CRL sources and caches hold.

When none of those covers a certificate in the path, the handshake fails with
`UnknownRevocationStatus`. A stapled response is therefore not enough by itself for a path with an
intermediate, whose status must come from a CRL. Few public web servers staple, so a client of the
Web PKI either turns revocation checking off or keeps the environment supplied with CRLs by other
means. An application that fetches CRLs does so outside the handshake and registers them on the
environment.

## Signature schemes

A verifier tells the peer which handshake signature schemes it accepts. certval's environment
cannot be asked which algorithms its providers verify, so the default follows this build's certval
software: ECDSA always, and RSA, Ed25519 and ML-DSA with the `rsa`, `eddsa` and `pqc` features. An
application whose environment verifies other algorithms, through a hardware or platform provider,
names its schemes with `with_signature_schemes`. The SHA-1 schemes and Ed448 are not offered.

## Alternate certificates

The `turducken` feature, off by default, is experimental and not covered by semantic versioning. It
adds `CertvalServerVerifier::with_alternates`. A client that calls it also tries the alternate
certificates embedded in a server's certificate, as [draft-davidben-lamps-turducken-certs] describes,
when the certificate itself has no valid path: a client that trusts only a post-quantum root can then
accept a server whose certificate a traditional CA issued. Verifying an ML-DSA signature takes the
`pqc` feature, or a provider that does it. Client certificates' alternates are not tried.

The `turducken-alternates` crate, re-exported as `turducken`, rebuilds the alternates. It needs
neither rustls nor certval, so other validators can use it alone.

[draft-davidben-lamps-turducken-certs]: https://datatracker.ietf.org/doc/draft-davidben-lamps-turducken-certs/

## Not done

- Raw public keys (RFC 7250) and certificate transparency are not supported.
- No network retrieval of intermediates or revocation data, as above.

## License

Apache-2.0 OR MIT.
