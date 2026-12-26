//! rustls-webpki's table of presented and reference DNS names, `PRESENTED_MATCHES_REFERENCE` in
//! `src/subject_name/dns_name.rs` of version 0.103.17, with its byte strings made strings and its
//! results made `bool`: a presented name webpki calls malformed is `false`. Its license:
//!
//! ```text
//! Copyright 2015 Brian Smith.
//!
//! Permission to use, copy, modify, and/or distribute this software for any
//! purpose with or without fee is hereby granted, provided that the above
//! copyright notice and this permission notice appear in all copies.
//!
//! THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHORS DISCLAIM ALL WARRANTIES
//! WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
//! MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR
//! ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
//! WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
//! ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
//! OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
//! ```

/// The name in a certificate, the name connected to, and whether the first matches the second.
pub(super) const PRESENTED_MATCHES_REFERENCE: &[(&str, &str, bool)] = &[
    ("", "a", false),
    ("a", "a", true),
    ("", "a", false),
    ("*.b.a", "c.b.a", true),
    ("*.b.a", "b.a", false),
    ("*.b.a", "b.a.", false),
    // Wildcard not in leftmost label
    ("d.c.b.a", "d.c.b.a", true),
    ("d.*.b.a", "d.c.b.a", false),
    ("d.c*.b.a", "d.c.b.a", false),
    ("d.c*.b.a", "d.cc.b.a", false),
    // case sensitivity
    (
        "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        true,
    ),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "abcdefghijklmnopqrstuvwxyz",
        true,
    ),
    ("aBc", "Abc", true),
    // digits
    ("a1", "a1", true),
    // A trailing dot indicates an absolute name, and absolute names can match
    // relative names, and vice-versa.
    ("example", "example", true),
    ("example.", "example.", false),
    ("example", "example.", true),
    ("example.", "example", false),
    ("example.com", "example.com", true),
    ("example.com.", "example.com.", false),
    ("example.com", "example.com.", true),
    ("example.com.", "example.com", false),
    ("example.com..", "example.com.", false),
    ("example.com..", "example.com", false),
    ("example.com...", "example.com.", false),
    // xn-- IDN prefix
    ("x*.b.a", "xa.b.a", false),
    ("x*.b.a", "xna.b.a", false),
    ("x*.b.a", "xn-a.b.a", false),
    ("x*.b.a", "xn--a.b.a", false),
    ("xn*.b.a", "xn--a.b.a", false),
    ("xn-*.b.a", "xn--a.b.a", false),
    ("xn--*.b.a", "xn--a.b.a", false),
    ("xn*.b.a", "xn--a.b.a", false),
    ("xn-*.b.a", "xn--a.b.a", false),
    ("xn--*.b.a", "xn--a.b.a", false),
    ("xn---*.b.a", "xn--a.b.a", false),
    // "*" cannot expand to nothing.
    ("c*.b.a", "c.b.a", false),
    // --------------------------------------------------------------------------
    // The rest of these are test cases adapted from Chromium's
    // x509_certificate_unittest.cc. The parameter order is the opposite in
    // Chromium's tests. Also, they Ok tests were modified to fit into this
    // framework or due to intentional differences between mozilla::pkix and
    // Chromium.
    ("foo.com", "foo.com", true),
    ("f", "f", true),
    ("i", "h", false),
    ("*.foo.com", "bar.foo.com", true),
    ("*.test.fr", "www.test.fr", true),
    ("*.test.FR", "wwW.tESt.fr", true),
    (".uk", "f.uk", false),
    ("?.bar.foo.com", "w.bar.foo.com", false),
    ("(www|ftp).foo.com", "www.foo.com", false), // regex!
    ("www.foo.com\0", "www.foo.com", false),
    ("www.foo.com\0*.foo.com", "www.foo.com", false),
    ("ww.house.example", "www.house.example", false),
    ("www.test.org", "test.org", false),
    ("*.test.org", "test.org", false),
    ("*.org", "test.org", false),
    // '*' must be the only character in the wildcard label
    ("w*.bar.foo.com", "w.bar.foo.com", false),
    ("ww*ww.bar.foo.com", "www.bar.foo.com", false),
    ("ww*ww.bar.foo.com", "wwww.bar.foo.com", false),
    ("w*w.bar.foo.com", "wwww.bar.foo.com", false),
    ("w*w.bar.foo.c0m", "wwww.bar.foo.com", false),
    ("wa*.bar.foo.com", "WALLY.bar.foo.com", false),
    ("*Ly.bar.foo.com", "wally.bar.foo.com", false),
    // Chromium does URL decoding of the reference ID, but we don't, and we also
    // require that the reference ID is valid, so we can't test these two.
    //     ("www.foo.com", "ww%57.foo.com", true),
    //     ("www&.foo.com", "www%26.foo.com", true),
    ("*.test.de", "www.test.co.jp", false),
    ("*.jp", "www.test.co.jp", false),
    ("www.test.co.uk", "www.test.co.jp", false),
    ("www.*.co.jp", "www.test.co.jp", false),
    ("www.bar.foo.com", "www.bar.foo.com", true),
    ("*.foo.com", "www.bar.foo.com", false),
    ("*.*.foo.com", "www.bar.foo.com", false),
    // Our matcher requires the reference ID to be a valid DNS name, so we cannot
    // test this case.
    //     ("*.*.bar.foo.com", "*..bar.foo.com", false),
    ("www.bath.org", "www.bath.org", true),
    // Our matcher requires the reference ID to be a valid DNS name, so we cannot
    // test these cases.
    // DNS_ID_MISMATCH("www.bath.org", ""),
    //     ("www.bath.org", "20.30.40.50", false),
    //     ("www.bath.org", "66.77.88.99", false),

    // IDN tests
    ("xn--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", true),
    (
        "*.xn--poema-9qae5a.com.br",
        "www.xn--poema-9qae5a.com.br",
        true,
    ),
    (
        "*.xn--poema-9qae5a.com.br",
        "xn--poema-9qae5a.com.br",
        false,
    ),
    ("xn--poema-*.com.br", "xn--poema-9qae5a.com.br", false),
    ("xn--*-9qae5a.com.br", "xn--poema-9qae5a.com.br", false),
    ("*--poema-9qae5a.com.br", "xn--poema-9qae5a.com.br", false),
    // The following are adapted from the examples quoted from
    //   http://tools.ietf.org/html/rfc6125#section-6.4.3
    // (e.g., *.example.com would match foo.example.com but
    // not bar.foo.example.com or example.com).
    ("*.example.com", "foo.example.com", true),
    ("*.example.com", "bar.foo.example.com", false),
    ("*.example.com", "example.com", false),
    ("baz*.example.net", "baz1.example.net", false),
    ("*baz.example.net", "foobaz.example.net", false),
    ("b*z.example.net", "buzz.example.net", false),
    // Wildcards should not be valid for public registry controlled domains,
    // and unknown/unrecognized domains, at least three domain components must
    // be present. For mozilla::pkix and NSS, there must always be at least two
    // labels after the wildcard label.
    ("*.test.example", "www.test.example", true),
    ("*.example.co.uk", "test.example.co.uk", true),
    ("*.example", "test.example", false),
    // The result is different than Chromium, because Chromium takes into account
    // the additional knowledge it has that "co.uk" is a TLD. mozilla::pkix does
    // not know that.
    ("*.co.uk", "example.co.uk", true),
    ("*.com", "foo.com", false),
    ("*.us", "foo.us", false),
    ("*", "foo", false),
    // IDN variants of wildcards and registry controlled domains.
    (
        "*.xn--poema-9qae5a.com.br",
        "www.xn--poema-9qae5a.com.br",
        true,
    ),
    (
        "*.example.xn--mgbaam7a8h",
        "test.example.xn--mgbaam7a8h",
        true,
    ),
    // RFC6126 allows this, and NSS accepts it, but Chromium disallows it.
    // TODO: File bug against Chromium.
    ("*.com.br", "xn--poema-9qae5a.com.br", true),
    ("*.xn--mgbaam7a8h", "example.xn--mgbaam7a8h", false),
    // Wildcards should be permissible for 'private' registry-controlled
    // domains. (In mozilla::pkix, we do not know if it is a private registry-
    // controlled domain or not.)
    ("*.appspot.com", "www.appspot.com", true),
    ("*.s3.amazonaws.com", "foo.s3.amazonaws.com", true),
    // Multiple wildcards are not valid.
    ("*.*.com", "foo.example.com", false),
    ("*.bar.*.com", "foo.bar.example.com", false),
    // Absolute vs relative DNS name tests. Although not explicitly specified
    // in RFC 6125, absolute reference names (those ending in a .) should
    // match either absolute or relative presented names.
    // TODO: File errata against RFC 6125 about this.
    ("foo.com.", "foo.com", false),
    ("foo.com", "foo.com.", true),
    ("foo.com.", "foo.com.", false),
    ("f.", "f", false),
    ("f", "f.", true),
    ("f.", "f.", false),
    ("*.bar.foo.com.", "www-3.bar.foo.com", false),
    ("*.bar.foo.com", "www-3.bar.foo.com.", true),
    ("*.bar.foo.com.", "www-3.bar.foo.com.", false),
    // We require the reference ID to be a valid DNS name, so we cannot test this
    // case.
    //     (".", ".", false),
    ("*.com.", "example.com", false),
    ("*.com", "example.com.", false),
    ("*.com.", "example.com.", false),
    ("*.", "foo.", false),
    ("*.", "foo", false),
    // The result is different than Chromium because we don't know that co.uk is
    // a TLD.
    ("*.co.uk.", "foo.co.uk", false),
    ("*.co.uk.", "foo.co.uk.", false),
];
