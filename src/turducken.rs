//! Alternate certificates embedded in an end entity certificate, per
//! [draft-davidben-lamps-turducken-certs-03][draft].
//!
//! An outer certificate carries each alternate certificate, which certifies the same subject and
//! key under another issuer, as an `AlternateIssuerInfo` in its embedded SCT extension.
//! [`alternates`] rebuilds them; each is then a certificate like any other, to be validated as RFC
//! 5280 describes.
//!
//! **Experimental.** The draft is not finished, and neither this module nor its feature is covered
//! by semantic versioning.
//!
//! [draft]: https://datatracker.ietf.org/doc/draft-davidben-lamps-turducken-certs/03/

use log::debug;

use const_oid::db::rfc5280::ID_CE_BASIC_CONSTRAINTS;
use const_oid::db::rfc5280::ID_CE_EXT_KEY_USAGE;
use const_oid::db::rfc5280::ID_CE_KEY_USAGE;
use const_oid::db::rfc5280::ID_CE_NAME_CONSTRAINTS;
use const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME;
use const_oid::db::rfc5280::ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES;
use const_oid::db::rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER;
use const_oid::db::rfc5280::ID_PE_SUBJECT_INFO_ACCESS;
use const_oid::db::rfc6962::CT_PRECERT_SCTS;
use der::asn1::BitString;
use der::asn1::ObjectIdentifier;
use der::asn1::OctetString;
use der::Decode;
use der::Encode;
use der::Sequence;
use spki::AlgorithmIdentifierOwned;
use spki::SubjectPublicKeyInfoOwned;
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
/// pre-hash forms (2.16.840.1.101.3.4.3.17-46), ML-KEM (2.16.840.1.101.3.4.4.1-3) or a composite
/// (1.3.6.1.5.5.7.6.37 and above).
fn is_post_quantum(oid: &ObjectIdentifier) -> bool {
    const NIST_SIGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3");
    const NIST_KEMS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4");
    const COMPOSITES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6");
    let (Some(parent), Some(last)) = (oid.parent(), oid.arcs().last()) else {
        return false;
    };
    (parent == NIST_SIGS && (17..=46).contains(&last))
        || (parent == NIST_KEMS && (1..=3).contains(&last))
        || (parent == COMPOSITES && last >= 37)
}

/// Splits a value with a two-byte big-endian length prefix from what follows it.
fn split_u16_prefixed(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = buf.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}

/// Decodes one entry of a SignedCertificateTimestampList: `None` when it is something other than an
/// `alternate_issuer_info`, such as a v1 SCT, or is a malformed one.
fn alternate_issuer_info(entry: &[u8]) -> Option<AlternateIssuerInfo> {
    // A v1 SCT starts with its one-byte version, 0, which no VersionedTransType starts with.
    let (transaction_type, body) = entry.split_first_chunk::<2>()?;
    if u16::from_be_bytes(*transaction_type) != ALTERNATE_ISSUER_INFO_TYPE {
        return None;
    }
    let Some((contents, [])) = split_u16_prefixed(body) else {
        debug!("ignoring a malformed alternate_issuer_info entry");
        return None;
    };
    AlternateIssuerInfo::from_der(contents)
        .inspect_err(|e| debug!("ignoring an AlternateIssuerInfo that does not decode: {e}"))
        .ok()
}

/// Reads the AlternateIssuerInfos from the contents of an embedded SCT extension: a DER-encoded
/// OCTET STRING that holds a TLS-encoded SignedCertificateTimestampList. A list whose own length is
/// wrong, or that has an empty entry, which its definition does not allow, yields none. One that
/// breaks off within an entry yields those before it.
fn read_alternate_issuer_infos(extn_value: &[u8]) -> Vec<AlternateIssuerInfo> {
    let list = OctetString::from_der(extn_value);
    let Some((mut entries, [])) = list
        .as_ref()
        .ok()
        .and_then(|list| split_u16_prefixed(list.as_bytes()))
    else {
        debug!("ignoring a malformed embedded SCT extension");
        return vec![];
    };
    let mut infos = vec![];
    while !entries.is_empty() {
        let Some((entry, rest)) = split_u16_prefixed(entries) else {
            debug!("ignoring the rest of an embedded SCT list: malformed entry");
            break;
        };
        if entry.is_empty() {
            debug!("ignoring an embedded SCT list with an empty entry");
            return vec![];
        }
        infos.extend(alternate_issuer_info(entry));
        entries = rest;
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

/// Rebuilds the alternate certificates carried by the DER-encoded certificate `outer`, in the order
/// it carries them, at most [`MAX_ALTERNATES`]. Nothing is verified: neither `outer`'s signature
/// nor an alternate's.
///
/// Empty for a certificate that carries none, that fails the checks of section 5.1, or whose key is
/// post-quantum, since section 6.1 has relying parties ignore alternates there. An alternate that
/// cannot be rebuilt is left out. The reason for either is logged at `debug`.
pub fn alternates(outer: &[u8]) -> Vec<Vec<u8>> {
    let Ok(outer) = Cert::from_der(outer) else {
        return vec![];
    };
    let tbs = &outer.tbs_certificate;
    let Some((final_extension, outer_extensions)) = tbs
        .extensions
        .as_deref()
        .and_then(<[Extension]>::split_last)
    else {
        return vec![];
    };
    if final_extension.extn_id != CT_PRECERT_SCTS {
        return vec![];
    }
    let infos = read_alternate_issuer_infos(final_extension.extn_value.as_bytes());
    if infos.is_empty() {
        return vec![];
    }

    let key_algorithm = &tbs.subject_public_key_info.algorithm.oid;
    let refusal = if tbs.version != Version::V3 {
        Some("it is not v3")
    } else if outer.signature_algorithm != tbs.signature {
        Some("its two signature algorithm fields differ")
    } else if tbs.issuer_unique_id.is_some() || tbs.subject_unique_id.is_some() {
        Some("it has a unique identifier")
    } else if outer_extensions
        .iter()
        .any(|e| e.extn_id == CT_PRECERT_SCTS)
    {
        Some("it has more than one embedded SCT extension")
    } else if is_post_quantum(key_algorithm) {
        Some("its key is post-quantum")
    } else {
        None
    };
    if let Some(refusal) = refusal {
        debug!("ignoring a certificate's alternates: {refusal}");
        return vec![];
    }
    if infos.len() > MAX_ALTERNATES {
        debug!("rebuilding {MAX_ALTERNATES} of {} alternates", infos.len());
    }

    infos
        .into_iter()
        .take(MAX_ALTERNATES)
        .filter_map(|info| {
            rebuild(&outer, outer_extensions, info)
                .inspect_err(|e| debug!("ignoring an alternate certificate: {e}"))
                .ok()
        })
        .collect()
}
