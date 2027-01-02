# certval-rustls

Certificate verifiers for [rustls](https://github.com/rustls/rustls) backed by
[certval](https://github.com/carl-wallace/rust-pki): a `ServerCertVerifier` for the server's
certificate in a client, and a `ClientCertVerifier` for client certificates in a server.

rustls verifies certificates with webpki by default, which suits the Web PKI. certval is an
RFC 5280 path builder and validator, and a verifier made from it brings what PKIs outside the Web
PKI rely on:

- **RFC 5280 in full.** Certificate policies and policy mappings, name constraints of every name
  form, trust anchor constraints (RFC 5937), and cross-certified or bridged hierarchies with more
  than one path to try.
- **Revocation without a fetch.** Stapled OCSP responses and CRLs held by the environment, with
  a choice of how strict to be when neither settles a certificate's status.
- **Ready-made trust stores.** A `PkiEnvironment` filled from the certval-stores crates brings
  the trust anchors and intermediates of a PKI, such as the Federal PKI or DoD, so paths are built
  through CAs the peer did not send.
- **The application's cryptographic providers.** Signatures on certificates and on the handshake
  are verified by the providers registered on the environment: certval's software, or a platform
  or hardware provider such as AWS-LC, OpenSSL, Security.framework or CNG.
- **Alternate certificates, experimentally.** With the `alternates` feature, a client or server can
  accept a post-quantum certificate embedded in the peer's certificate.

## What a verifier does

A verifier builds a path from the peer's certificate to a trust anchor of the `PkiEnvironment`,
through the environment's intermediates or certificates provided by the peer. It validates the path
using the configured `CertificationPathSettings`. As appropriate in a TLS context, the peer's
certificate must also assert server or client authentication, and must not be a CA certificate.
Sample code is provided for [`CertvalServerVerifier`] and [`CertvalClientVerifier`] to demonstrate
usage. A few things to note are below:

- A client's verifier matches the server's name against the certificate's subject alternative
  names. The subject's common name is not consulted.
- A certificate with no extended key usage extension, or whose extension holds
  `anyExtendedKeyUsage`, is accepted for server and client authentication, as RFC 5280 permits.
  rustls's webpki verifiers do not accept the second.
- A server's verifier sends clients the names of the environment's issuing CAs as hints for
  choosing a certificate. `with_root_hint_subjects` sets other names, or none.
- `with_observer` has a verifier report the path each peer was accepted through, and certval's
  results for it.

[`environment_from_trust_anchors`] makes a `PkiEnvironment` and settings in one step, from a set of
provided trust anchors and a choice of revocation checking, for an application that has no
environment of its own.

## Revocation

Revocation is checked with locally available artifacts, all of which are optional:

- stapled OCSP responses provided by the peer for the end entity certificate;
- CRL sources registered with the PKI environment
- a revocation status cache.

Because revocation status support is inconsistent in many TLS contexts, a `certval-rustls`-specific
setting is defined to determine what happens when revocation status cannot be determined. This can
be set with [`set_revocation_checking`]:

| `RevocationChecking` | A certificate without revocation data |
|---|---|
| `Required` | is rejected, with `UnknownRevocationStatus` |
| `RequiredForEndEntity` | is rejected it is the peer certificate, else accepted |
| `WhenAvailable` | is accepted |
| `Off` | is accepted; revocation is not checked at all |

See [`set_revocation_checking`] for additional details.

Without a cache, a certificate's status is checked against source artifacts for each handshake.
Given a duration, `set_revocation_checking` registers a `RevocationCache` on the environment. Status
is then kept until the `nextUpdate` of the source artifact or for that duration from the artifact's
`thisUpdate`, whichever is sooner. While a status is cached, a newer CRL is not consulted for that
certificate, so the duration is best set near the interval at which the CA issues CRLs.

A CRL that has expired is not used, so a certificate whose only CRL has expired is one without
revocation data.

A stapled response covers the peer's certificate and nothing above it, so under `Required` a path
with an intermediate needs a CRL for the intermediate. `RequiredForEndEntity` is the level for a
client that expects servers to staple. If a peer's certificate arrives with no stapled response, a
CRL must be available locally to determine the revocation status.

Nothing is fetched at any level. rustls calls verifiers from inside the handshake, through traits
that are synchronous, and certval's retrieval of CRLs and OCSP responses is asynchronous. An
application that wants fetched revocation data must fetch it outside the handshake and register it
on the environment.

## Signature schemes

A verifier tells the peer which handshake signature schemes it accepts. certval's environment
cannot be asked which algorithms its providers verify, so the default follows this build's certval
software: ECDSA with the `rustcrypto` feature, which is on by default, and RSA, Ed25519 and ML-DSA
with the `rsa`, `eddsa` and `pqc` features. An application whose environment verifies other
algorithms, through a hardware or platform provider, names its schemes with
`with_signature_schemes`. The SHA-1 schemes and Ed448 are not offered.

An application that uses only such providers can leave certval's software out with
`default-features = false`. No schemes are offered by default then, so it must name them.

## Alternate certificates

The `alternates` feature, off by default, is experimental: it follows a draft that is not finished.
It adds `with_alternates` to both verifiers, which has a verifier try the alternate certificates
embedded in the peer's certificate, as [draft-davidben-lamps-turducken-certs] describes. The first
certificate that validates is accepted. `AlternateChecking::OuterFirst` tries the certificate itself
and then its alternates, `InnerFirst` the alternates first, and `Off`, the default, ignores them. A
client that trusts only a post-quantum root can then accept a server whose certificate a
traditional CA issued, and a server can do the same for a client. Verifying an ML-DSA signature
takes the `pqc` feature, or a provider that does it.

An alternate has its own issuer and serial number, and rustls reports only the certificate the peer
sent. An application that authorizes clients by either takes the accepted certificate from
`with_observer`. A server may also need `with_root_hint_subjects`, since the hints taken from its
environment can name an alternate's issuer and not that of the certificate the client holds.

The `alternate-certificates` crate rebuilds the alternates, and the feature re-exports its items
from this crate. It needs
neither rustls nor certval, so other validators can use it alone.

[draft-davidben-lamps-turducken-certs]: https://datatracker.ietf.org/doc/draft-davidben-lamps-turducken-certs/

## Not done

- Raw public keys (RFC 7250) are not supported.
- Certificate transparency is not checked.
- No network retrieval of intermediates or revocation data, as above.

## License

Apache-2.0 OR MIT.
