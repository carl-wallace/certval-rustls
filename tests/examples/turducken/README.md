# Certificates that carry alternates

- `openssl-34225-chain`: `test/certs/turducken-chain-*.pem` of
  <https://github.com/openssl/openssl/pull/34225> at `cc965201c0d8d7c296d8d266d50682314f6b1db1`, under
  OpenSSL's Apache-2.0 license, converted from PEM to DER and otherwise unchanged: server
  certificates, the intermediates sent with them, and the classical and ML-DSA roots. The pull
  request was open at the time.
- `pkits-ml-dsa-65`: the PKITS end entity certificates recut as certificates that carry an
  alternate, per draft-davidben-lamps-turducken-certs-03, made with pcp-rs. Each outer certificate
  is a PKITS RSA 2048 end entity certificate, reissued by its PKITS issuer with an alternate
  in its SCT extension that an ML-DSA-65 clone of the same CA issued. The clone's CAs have their
  own names and key identifiers, so no path crosses between the hierarchies. Every outer
  certificate should get the PKITS verdict under `rsa_2048`, and every alternate the same verdict
  under `ml_dsa_65`.
  - `outer`: the 219 outer certificates, named as in PKITS.
  - `alternate`: their alternates as issued, which a relying party rebuilds from the outer
    certificates.
  - `rsa_2048` and `ml_dsa_65`: each hierarchy's trust anchor (`ta`), CA certificates (`certs`)
    and CRLs (`crls`).
  - `pkits_settings`: the path validation settings of each PKITS settings group, with PKITS's time
    of interest.
  - `expected.txt`: the PKITS verdict for each certificate under each group it is validated in,
    with a note where certval's differs.

  The DSA cases and Validpre2000UTCnotBeforeDateTest3 are not in the set, and no private key is.
