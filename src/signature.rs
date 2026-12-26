//! Handshake signatures, verified through the `PkiEnvironment` as certificate signatures are.

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::CertificateDer;
use rustls::CertificateError;
use rustls::DigitallySignedStruct;
use rustls::PeerMisbehaved;
use rustls::SignatureScheme;

use const_oid::db::fips204::ID_ML_DSA_44;
use const_oid::db::fips204::ID_ML_DSA_65;
use const_oid::db::fips204::ID_ML_DSA_87;
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::db::rfc5912::ECDSA_WITH_SHA_384;
use const_oid::db::rfc5912::ECDSA_WITH_SHA_512;
use const_oid::db::rfc5912::ID_EC_PUBLIC_KEY;
use const_oid::db::rfc5912::ID_RSASSA_PSS;
use const_oid::db::rfc5912::RSA_ENCRYPTION;
use const_oid::db::rfc5912::SECP_256_R_1;
use const_oid::db::rfc5912::SECP_384_R_1;
use const_oid::db::rfc5912::SECP_521_R_1;
use const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION;
use const_oid::db::rfc5912::SHA_384_WITH_RSA_ENCRYPTION;
use const_oid::db::rfc5912::SHA_512_WITH_RSA_ENCRYPTION;
use const_oid::db::rfc8410::ID_ED_25519;
use const_oid::AssociatedOid;
use der::asn1::BitString;
use der::asn1::ObjectIdentifier;
use der::Any;
use der::Decode;
use der::Encode;
use pkcs1::RsaPssParamsRef;
use spki::AlgorithmIdentifierOwned;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::Certificate;

use certval::PkiEnvironment;

/// The public key algorithm a scheme's signatures are made with.
enum KeyKind {
    /// rsaEncryption; the `rsa_pss_rsae` schemes sign with such a key too.
    Rsa,
    /// id-ecPublicKey on the named curve, which TLS 1.3 fixes for each scheme and TLS 1.2 does not.
    Ec(ObjectIdentifier),
    /// A key whose algorithm identifier is the signature's own.
    Same,
}

fn bare(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

fn with_null(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: Some(Any::null()),
    }
}

/// RSASSA-PSS with MGF1 over the same hash and a salt as long as the hash, as RFC 8446 section
/// 4.2.3 defines the `rsa_pss_rsae` schemes.
fn rsa_pss<D: AssociatedOid>(salt_len: u8) -> Option<AlgorithmIdentifierOwned> {
    let params = RsaPssParamsRef::new::<D>(salt_len).to_der().ok()?;
    let params = Any::from_der(&params).ok()?;
    Some(AlgorithmIdentifierOwned {
        oid: ID_RSASSA_PSS,
        parameters: Some(params),
    })
}

/// The X.509 signature algorithm a TLS signature scheme names, and the kind of key that makes it.
/// `None` for a scheme with no counterpart here: the SHA-1 schemes, Ed448 and any unknown one.
/// Whether the algorithm is available is the `PkiEnvironment`'s to say, when asked to verify.
fn algorithm(scheme: SignatureScheme) -> Option<(AlgorithmIdentifierOwned, KeyKind)> {
    use SignatureScheme as S;
    Some(match scheme {
        S::RSA_PKCS1_SHA256 => (with_null(SHA_256_WITH_RSA_ENCRYPTION), KeyKind::Rsa),
        S::RSA_PKCS1_SHA384 => (with_null(SHA_384_WITH_RSA_ENCRYPTION), KeyKind::Rsa),
        S::RSA_PKCS1_SHA512 => (with_null(SHA_512_WITH_RSA_ENCRYPTION), KeyKind::Rsa),
        S::RSA_PSS_SHA256 => (rsa_pss::<sha2::Sha256>(32)?, KeyKind::Rsa),
        S::RSA_PSS_SHA384 => (rsa_pss::<sha2::Sha384>(48)?, KeyKind::Rsa),
        S::RSA_PSS_SHA512 => (rsa_pss::<sha2::Sha512>(64)?, KeyKind::Rsa),
        S::ECDSA_NISTP256_SHA256 => (bare(ECDSA_WITH_SHA_256), KeyKind::Ec(SECP_256_R_1)),
        S::ECDSA_NISTP384_SHA384 => (bare(ECDSA_WITH_SHA_384), KeyKind::Ec(SECP_384_R_1)),
        S::ECDSA_NISTP521_SHA512 => (bare(ECDSA_WITH_SHA_512), KeyKind::Ec(SECP_521_R_1)),
        S::ED25519 => (bare(ID_ED_25519), KeyKind::Same),
        S::ML_DSA_44 => (bare(ID_ML_DSA_44), KeyKind::Same),
        S::ML_DSA_65 => (bare(ID_ML_DSA_65), KeyKind::Same),
        S::ML_DSA_87 => (bare(ID_ML_DSA_87), KeyKind::Same),
        _ => return None,
    })
}

/// Whether `spki` is a key of the kind `scheme` signs with. Under TLS 1.3 an ECDSA scheme names its
/// curve; under TLS 1.2 it names only the hash, so any curve is accepted there.
fn key_fits(
    spki: &SubjectPublicKeyInfoOwned,
    signature: &AlgorithmIdentifierOwned,
    kind: &KeyKind,
    tls13: bool,
) -> bool {
    match kind {
        KeyKind::Rsa => spki.algorithm.oid == RSA_ENCRYPTION,
        KeyKind::Ec(curve) => {
            spki.algorithm.oid == ID_EC_PUBLIC_KEY
                && (!tls13
                    || spki
                        .algorithm
                        .parameters
                        .as_ref()
                        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                        .as_ref()
                        == Some(curve))
        }
        KeyKind::Same => spki.algorithm.oid == signature.oid,
    }
}

/// The schemes a verifier offers unless told otherwise: ECDSA, which certval's software always
/// verifies, and those of each algorithm this build's certval software was given by feature: `rsa`,
/// `eddsa` and `pqc`. An application whose `PkiEnvironment` verifies other algorithms, through a
/// hardware or platform provider, names its schemes with a verifier's `with_signature_schemes`.
pub fn default_signature_schemes() -> Vec<SignatureScheme> {
    use SignatureScheme as S;
    let mut schemes = vec![
        S::ECDSA_NISTP384_SHA384,
        S::ECDSA_NISTP256_SHA256,
        S::ECDSA_NISTP521_SHA512,
    ];
    if cfg!(feature = "eddsa") {
        schemes.push(S::ED25519);
    }
    if cfg!(feature = "rsa") {
        schemes.extend([
            S::RSA_PSS_SHA512,
            S::RSA_PSS_SHA384,
            S::RSA_PSS_SHA256,
            S::RSA_PKCS1_SHA512,
            S::RSA_PKCS1_SHA384,
            S::RSA_PKCS1_SHA256,
        ]);
    }
    if cfg!(feature = "pqc") {
        schemes.extend([S::ML_DSA_87, S::ML_DSA_65, S::ML_DSA_44]);
    }
    schemes
}

/// Verifies the handshake signature `dss` over `message` with the key in `cert`, through `pe`'s
/// signature verifiers. The scheme must be one of `offered`, and the key of the kind the scheme
/// signs with. Under TLS 1.3 the PKCS #1 v1.5 schemes are refused and an ECDSA scheme's curve must
/// be the key's (RFC 8446, section 4.2.3).
pub(crate) fn verify(
    pe: &PkiEnvironment,
    offered: &[SignatureScheme],
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    tls13: bool,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    use SignatureScheme as S;
    let pkcs1 = matches!(
        dss.scheme,
        S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512
    );
    if !offered.contains(&dss.scheme) || (tls13 && pkcs1) {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    let Some((signature_algorithm, kind)) = algorithm(dss.scheme) else {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    };
    let cert = Certificate::from_der(cert.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    if !key_fits(spki, &signature_algorithm, &kind, tls13) {
        return Err(
            CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: signature_algorithm.oid.as_bytes().to_vec(),
                public_key_algorithm_id: spki.algorithm.oid.as_bytes().to_vec(),
            }
            .into(),
        );
    }
    let signature =
        BitString::from_bytes(dss.signature()).map_err(|_| CertificateError::BadSignature)?;
    match pe.verify_signature_message(pe, message, &signature, &signature_algorithm, spki) {
        Ok(()) => Ok(HandshakeSignatureValid::assertion()),
        // No provider in the environment verifies the algorithm.
        Err(certval::Error::Unrecognized) => {
            Err(CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: signature_algorithm.oid.as_bytes().to_vec(),
                supported_algorithms: vec![],
            }
            .into())
        }
        Err(_) => Err(CertificateError::BadSignature.into()),
    }
}
