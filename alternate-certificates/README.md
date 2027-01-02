# alternate-certificates

Rebuilds the alternate certificates embedded in an end entity certificate, as
[draft-davidben-lamps-turducken-certs-03] describes.

An outer certificate carries each alternate certificate, which certifies the same subject and key
under another issuer, as an `AlternateIssuerInfo` in its embedded SCT extension. [`alternates`]
rebuilds them, and says why any was left out. Nothing is verified: each is then a certificate like
any other, to be validated as RFC 5280 describes.

**Experimental.** The draft is not finished, and this crate will change with it.

It needs neither `std` nor a cryptographic provider. `certval-rustls` uses it to try the
alternates in a server's or a client's certificate.

[draft-davidben-lamps-turducken-certs-03]: https://datatracker.ietf.org/doc/draft-davidben-lamps-turducken-certs/03/

## License

Apache-2.0 OR MIT.
