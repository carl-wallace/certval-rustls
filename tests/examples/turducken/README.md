# Alternate certificate test vectors

Others' vectors, converted from PEM to DER and otherwise unchanged. In `draft-03` and
`openssl-34225` each case is a folder holding `outer.der` and the alternate certificates expected of
it, `alternate-0.der` onward; a case with none of those yields no alternates.

- `draft-03`: `test-vectors/cases` of <https://github.com/davidben/turducken-certs>, the vectors
  draft-davidben-lamps-turducken-certs-03 points to, fetched 2026-12-25.
- `openssl-34225`: `test/recipes/60-test_x509_turducken_data` of
  <https://github.com/openssl/openssl/pull/34225> at `cc965201c0d8d7c296d8d266d50682314f6b1db1`, under
  OpenSSL's Apache-2.0 license. The pull request was open at the time.
- `openssl-34225-chain`: `test/certs/turducken-chain-*.pem` of the same commit and license: server
  certificates, the intermediates sent with them, and the classical and ML-DSA roots.
