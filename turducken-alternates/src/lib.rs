#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms, unused_qualifications)]
// A panic while verifying is a denial of service, on input a peer chose, so this code returns
// errors rather than unwrapping.
#![cfg_attr(not(test), warn(clippy::unwrap_used, clippy::expect_used))]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};

use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS,
    ID_CE_SUBJECT_ALT_NAME, ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES, ID_CE_SUBJECT_KEY_IDENTIFIER,
    ID_PE_SUBJECT_INFO_ACCESS,
};
use const_oid::db::rfc6962::CT_PRECERT_SCTS;
use der::asn1::{BitString, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::certificate::Raw;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use x509_cert::Version;

/// The `alternate_issuer_info` VersionedTransType (section 4.2.1).
pub const ALTERNATE_ISSUER_INFO_TYPE: u16 = 0x3EA8;

/// id-pe-outerCertificateBinding (section 4.3).
pub const ID_PE_OUTER_CERTIFICATE_BINDING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.8");

/// The most alternates rebuilt from one outer certificate. Section 5 asks for a limit, since a
/// certificate not yet verified can carry any number of them.
pub const MAX_ALTERNATES: usize = 8;

/// id-CABFOrganizationIdentifier
const ID_CABF_ORGANIZATION_IDENTIFIER: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.23.140.3.1");

/// The extensions section 4.1 forbids among issuer-specific ones, rejected as section 5.2
/// describes.
const FORBIDDEN_ISSUER_EXTENSIONS: [ObjectIdentifier; 9] = [
    ID_CE_SUBJECT_KEY_IDENTIFIER,
    ID_CE_KEY_USAGE,
    ID_CE_SUBJECT_ALT_NAME,
    ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES,
    ID_CE_BASIC_CONSTRAINTS,
    ID_CE_NAME_CONSTRAINTS,
    ID_CE_EXT_KEY_USAGE,
    ID_PE_SUBJECT_INFO_ACCESS,
    ID_CABF_ORGANIZATION_IDENTIFIER,
];

/// ```text
/// AlternateIssuerInfo ::= SEQUENCE {
///     certSerialNumber     CertificateSerialNumber,
///     signatureAlgorithm   AlgorithmIdentifier{SIGNATURE-ALGORITHM,
///                              {SignatureAlgorithms}},
///     issuer               Name,
///     commonExtensionCount INTEGER (0..MAX),
///     issuerExtensions     SEQUENCE OF Extension{{CertExtensions}},
///     signatureValue       BIT STRING
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct AlternateIssuerInfo {
    pub cert_serial_number: SerialNumber<Raw>,
    pub signature_algorithm: AlgorithmIdentifierOwned,
    pub issuer: Name,
    pub common_extension_count: u32,
    pub issuer_extensions: Vec<Extension>,
    pub signature_value: BitString,
}

/// ```text
/// OuterCertificateBinding ::= SEQUENCE {
///     certSerialNumber     CertificateSerialNumber,
///     signatureAlgorithm   AlgorithmIdentifier{SIGNATURE-ALGORITHM,
///                             {SignatureAlgorithms}},
///     issuer               Name,
///     commonExtensionCount INTEGER (0..MAX),
///     issuerExtensions     SEQUENCE OF Extension{{CertExtensions}}
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct OuterCertificateBinding {
    pub cert_serial_number: SerialNumber<Raw>,
    pub signature_algorithm: AlgorithmIdentifierOwned,
    pub issuer: Name,
    pub common_extension_count: u32,
    pub issuer_extensions: Vec<Extension>,
}

/// A TBSCertificate whose fields can be replaced, as x509-cert's cannot.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Tbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: SerialNumber<Raw>,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity<Raw>,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitString>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitString>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

/// A Certificate whose fields can be replaced, as x509-cert's cannot.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Cert {
    tbs_certificate: Tbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

/// Whether `oid` identifies a post-quantum or composite public key: ML-DSA, SLH-DSA and their
/// pre-hash forms (2.16.840.1.101.3.4.3.17-46), ML-KEM (2.16.840.1.101.3.4.4.1-3) or a composite:
/// composite ML-DSA (1.3.6.1.5.5.7.6.37-54, RFC 10073) or composite ML-KEM (1.3.6.1.5.5.7.6.55-66,
/// draft-ietf-lamps-pq-composite-kem).
fn is_post_quantum(oid: &ObjectIdentifier) -> bool {
    const NIST_SIGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3");
    const NIST_KEMS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4");
    const COMPOSITES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6");
    let (Some(parent), Some(last)) = (oid.parent(), oid.arcs().last()) else {
        return false;
    };
    (parent == NIST_SIGS && (17..=46).contains(&last))
        || (parent == NIST_KEMS && (1..=3).contains(&last))
        || (parent == COMPOSITES && (37..=66).contains(&last))
}

/// Splits a value with a two-byte big-endian length prefix from what follows it.
fn split_u16_prefixed(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = buf.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}

/// What one entry of a SignedCertificateTimestampList is.
enum Entry {
    Alternate(AlternateIssuerInfo),
    /// An `alternate_issuer_info` that does not decode.
    Malformed,
    /// Something else, such as a v1 SCT.
    Other,
}

/// Decodes one entry of a SignedCertificateTimestampList.
fn read_entry(entry: &[u8]) -> Entry {
    // A v1 SCT starts with its one-byte version, 0, which no VersionedTransType starts with.
    let Some((transaction_type, body)) = entry.split_first_chunk::<2>() else {
        return Entry::Other;
    };
    if u16::from_be_bytes(*transaction_type) != ALTERNATE_ISSUER_INFO_TYPE {
        return Entry::Other;
    }
    let Some((contents, [])) = split_u16_prefixed(body) else {
        return Entry::Malformed;
    };
    AlternateIssuerInfo::from_der(contents).map_or(Entry::Malformed, Entry::Alternate)
}

/// Reads the AlternateIssuerInfos from the contents of an embedded SCT extension: a DER-encoded
/// OCTET STRING that holds a TLS-encoded SignedCertificateTimestampList. A list whose own length is
/// wrong, or that has an empty entry, which its definition does not allow, yields none. One that
/// breaks off within an entry yields those before it. What is passed over is noted in `skipped`.
fn read_alternate_issuer_infos(
    extn_value: &[u8],
    skipped: &mut Vec<String>,
) -> Vec<AlternateIssuerInfo> {
    let list = OctetString::from_der(extn_value);
    let Some((mut entries, [])) = list
        .as_ref()
        .ok()
        .and_then(|list| split_u16_prefixed(list.as_bytes()))
    else {
        skipped.push("the embedded SCT extension is malformed".to_string());
        return vec![];
    };
    let mut infos = vec![];
    // Counted, not noted one by one: a certificate not yet verified can carry any number of them.
    let mut malformed = 0;
    while !entries.is_empty() {
        let Some((entry, rest)) = split_u16_prefixed(entries) else {
            skipped.push("the embedded SCT list breaks off within an entry".to_string());
            break;
        };
        if entry.is_empty() {
            skipped.push("the embedded SCT list has an empty entry".to_string());
            return vec![];
        }
        match read_entry(entry) {
            Entry::Alternate(info) => infos.push(info),
            Entry::Malformed => malformed += 1,
            Entry::Other => {}
        }
        entries = rest;
    }
    if malformed > 0 {
        skipped.push(format!("{malformed} alternate(s) did not decode"));
    }
    infos
}

/// Rebuilds one alternate certificate: section 5.1, steps 2 to 11, with the check of step 1 that
/// depends on the alternate. `outer_extensions` is the outer certificate's, without the final one.
/// The error says why it cannot be rebuilt.
fn rebuild(
    outer: &Cert,
    outer_extensions: &[Extension],
    info: AlternateIssuerInfo,
) -> Result<Vec<u8>, String> {
    let (common_extensions, outer_issuer_extensions) = usize::try_from(info.common_extension_count)
        .ok()
        .and_then(|count| outer_extensions.split_at_checked(count))
        .ok_or("commonExtensionCount exceeds the outer certificate's extensions")?;
    if let Some(extension) = outer_issuer_extensions
        .iter()
        .chain(&info.issuer_extensions)
        .find(|e| FORBIDDEN_ISSUER_EXTENSIONS.contains(&e.extn_id))
    {
        return Err(format!(
            "{} is not allowed as an issuer-specific extension",
            extension.extn_id
        ));
    }

    let binding = OuterCertificateBinding {
        cert_serial_number: outer.tbs_certificate.serial_number.clone(),
        signature_algorithm: outer.signature_algorithm.clone(),
        issuer: outer.tbs_certificate.issuer.clone(),
        common_extension_count: info.common_extension_count,
        issuer_extensions: outer_issuer_extensions.to_vec(),
    };
    let binding = binding
        .to_der()
        .and_then(OctetString::new)
        .map_err(|e| e.to_string())?;
    let mut extensions = common_extensions.to_vec();
    extensions.extend(info.issuer_extensions);
    extensions.push(Extension {
        extn_id: ID_PE_OUTER_CERTIFICATE_BINDING,
        critical: false,
        extn_value: binding,
    });

    let alternate = Cert {
        tbs_certificate: Tbs {
            serial_number: info.cert_serial_number,
            signature: info.signature_algorithm.clone(),
            issuer: info.issuer,
            extensions: Some(extensions),
            ..outer.tbs_certificate.clone()
        },
        signature_algorithm: info.signature_algorithm,
        signature: info.signature_value,
    };
    alternate.to_der().map_err(|e| e.to_string())
}

/// The alternate certificates of one outer certificate.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Alternates {
    /// The alternates rebuilt, each a DER-encoded certificate, in the order the outer certificate
    /// carries them.
    pub certificates: Vec<Vec<u8>>,
    /// Why anything was left out, for a log or a report; the wording may change. Empty when nothing
    /// was, as for an ordinary certificate.
    pub skipped: Vec<String>,
}

impl Alternates {
    fn none(reason: impl Into<String>) -> Self {
        Self {
            certificates: vec![],
            skipped: vec![reason.into()],
        }
    }
}

/// Rebuilds the alternate certificates carried by the DER-encoded certificate `outer`, at most
/// [`MAX_ALTERNATES`]. Nothing is verified: neither `outer`'s signature nor an alternate's.
///
/// None are rebuilt from a certificate that fails the checks of section 5.1, or whose key is
/// post-quantum, since section 6.1 has relying parties ignore alternates there. Nor from one with a
/// second embedded SCT extension: section 5.1 does not list that, but the draft's test vectors
/// expect it, and RFC 5280 forbids a certificate two instances of an extension.
pub fn alternates(outer: &[u8]) -> Alternates {
    let outer = match Cert::from_der(outer) {
        Ok(outer) => outer,
        Err(e) => return Alternates::none(format!("the certificate does not decode: {e}")),
    };
    let tbs = &outer.tbs_certificate;
    let Some((final_extension, outer_extensions)) = tbs
        .extensions
        .as_deref()
        .and_then(<[Extension]>::split_last)
    else {
        return Alternates::default();
    };
    if final_extension.extn_id != CT_PRECERT_SCTS {
        return Alternates::default();
    }
    let mut skipped = vec![];
    let infos = read_alternate_issuer_infos(final_extension.extn_value.as_bytes(), &mut skipped);
    if infos.is_empty() {
        return Alternates {
            certificates: vec![],
            skipped,
        };
    }

    let key_algorithm = &tbs.subject_public_key_info.algorithm.oid;
    let rejection = if tbs.version != Version::V3 {
        Some("the certificate is not v3")
    } else if outer.signature_algorithm != tbs.signature {
        Some("the certificate's two signature algorithm fields differ")
    } else if tbs.issuer_unique_id.is_some() || tbs.subject_unique_id.is_some() {
        Some("the certificate has a unique identifier")
    } else if outer_extensions
        .iter()
        .any(|e| e.extn_id == CT_PRECERT_SCTS)
    {
        Some("the certificate has more than one embedded SCT extension")
    } else if is_post_quantum(key_algorithm) {
        Some("the certificate's key is post-quantum")
    } else {
        None
    };
    if let Some(rejection) = rejection {
        return Alternates::none(rejection);
    }
    if infos.len() > MAX_ALTERNATES {
        skipped.push(format!(
            "only the first {MAX_ALTERNATES} of {} alternates are rebuilt",
            infos.len()
        ));
    }

    let mut certificates = vec![];
    for info in infos.into_iter().take(MAX_ALTERNATES) {
        let issuer = info.issuer.to_string();
        match rebuild(&outer, outer_extensions, info) {
            Ok(certificate) => certificates.push(certificate),
            Err(reason) => skipped.push(format!("the alternate from {issuer}: {reason}")),
        }
    }
    Alternates {
        certificates,
        skipped,
    }
}
