// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! X.509 certificate parsing and inspection.

use super::{Error, ErrorKind, ErrorScope, MAX_CERT_DER};
use crate::aws_lc::{
    d2i_X509, ASN1_TIME_to_posix, CBS_asn1_oid_to_text, CBS_get_any_asn1_element,
    CBS_is_valid_asn1_bitstring, CBS_is_valid_asn1_integer, CBS_is_valid_asn1_oid, CBS_len,
    CBS_peek_asn1_tag, ERR_peek_error, X509_get0_notAfter, X509_get0_notBefore, CBS_ASN1_BITSTRING,
    CBS_ASN1_BOOLEAN, CBS_ASN1_CONSTRUCTED, CBS_ASN1_INTEGER, CBS_ASN1_OBJECT,
    CBS_ASN1_OCTETSTRING, CBS_ASN1_SEQUENCE, CBS_ASN1_SET, CBS_ASN1_TAG_SHIFT, ERR_GET_REASON,
    ERR_R_INTERNAL_ERROR, ERR_R_MALLOC_FAILURE, X509,
};
use crate::cbs::build_CBS;
use crate::encoding::PublicKeyX509Der;
use crate::ptr::LcPtr;
use core::ffi::{c_long, CStr};
use core::fmt;
use core::ptr::null_mut;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// An owned X.509 certificate. Clones share the original encoded bytes.
///
/// Parsing and inspection do not verify the signature, trust, identity,
/// validity period, or suitability for a particular purpose.
#[derive(Clone)]
pub struct Certificate(Arc<[u8]>);

impl Certificate {
    /// Parses a single DER-encoded certificate with AWS-LC and copies its bytes.
    ///
    /// This uses the native decoder's acceptance rules, not a separate strict
    /// DER validator. Inspection of original fields may require DER framing
    /// even when the native parser accepts a more permissive encoding.
    /// Unsupported public-key algorithms do not prevent parsing.
    ///
    /// # Errors
    /// Returns an error for a native parse failure, trailing data, or an input
    /// larger than 64 KiB.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() > MAX_CERT_DER {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let _errors = ErrorScope::new();
        decode_native(der)?;
        Ok(Self(der.into()))
    }

    /// Returns the original encoding without normalization or re-encoding.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Returns the original INTEGER contents, including the sign octet if present.
    ///
    /// # Errors
    /// Returns an error if the field cannot be located in the original DER.
    pub fn serial_number(&self) -> Result<&[u8], Error> {
        Ok(self.tbs()?.read(INTEGER)?.value)
    }

    /// Returns the issuer's distinguished name, preserving RDN grouping.
    ///
    /// # Errors
    /// Returns an error if the name cannot be decoded from the original DER.
    pub fn issuer(&self) -> Result<DistinguishedName<'_>, Error> {
        DistinguishedName::from_der(self.issuer_reader()?.read(SEQUENCE)?.der)
    }

    /// Returns the subject's distinguished name, preserving RDN grouping.
    ///
    /// # Errors
    /// Returns an error if the name cannot be decoded from the original DER.
    pub fn subject(&self) -> Result<DistinguishedName<'_>, Error> {
        let mut reader = self.issuer_reader()?;
        reader.read(SEQUENCE)?; // issuer
        reader.read(SEQUENCE)?; // validity
        DistinguishedName::from_der(reader.read(SEQUENCE)?.der)
    }

    /// Returns the certificate's validity bounds, without checking the current time.
    ///
    /// # Errors
    /// Returns an error if the certificate or either encoded time cannot be decoded.
    pub fn validity(&self) -> Result<Validity, Error> {
        let _errors = ErrorScope::new();
        let native = decode_native(self.as_der())?;
        let mut not_before = 0;
        let mut not_after = 0;
        // Both pointers borrow from the live X509. Do not pass null: AWS-LC
        // treats a null ASN1_TIME as a request for the current time.
        unsafe {
            let before = X509_get0_notBefore(native.as_const_ptr());
            let after = X509_get0_notAfter(native.as_const_ptr());
            if before.is_null()
                || after.is_null()
                || ASN1_TIME_to_posix(before, &mut not_before) != 1
                || ASN1_TIME_to_posix(after, &mut not_after) != 1
            {
                return Err(ErrorKind::MalformedInput.into());
            }
        }
        Ok(Validity {
            not_before,
            not_after,
        })
    }

    /// Returns the complete original `SubjectPublicKeyInfo` DER, including its
    /// algorithm parameters, even if AWS-LC does not support the key algorithm.
    /// The receiving signature or encryption API still decides whether the key
    /// is usable for that operation.
    ///
    /// # Errors
    /// Returns an error if the key cannot be located in the original DER.
    pub fn public_key_der(&self) -> Result<PublicKeyX509Der<'static>, Error> {
        Ok(PublicKeyX509Der::new(self.spki_der()?.to_vec()))
    }

    /// Inspects the original SPKI algorithm and key bits without interpreting the
    /// algorithm-specific key contents or parameters.
    ///
    /// # Errors
    /// Returns an error if the SPKI framing or its fields cannot be decoded.
    pub fn subject_public_key_info(&self) -> Result<SubjectPublicKeyInfo<'_>, Error> {
        let der = self.spki_der()?;
        let mut spki = DerReader::sequence(der)?;
        let mut algorithm = spki.read(SEQUENCE)?.reader();
        let oid = algorithm.read(OID)?.oid()?;
        let parameters_der = if algorithm.is_empty() {
            None
        } else {
            Some(algorithm.next()?.der)
        };
        algorithm.finish()?;
        let subject_public_key = spki.read(BIT_STRING)?.bit_string()?;
        spki.finish()?;
        Ok(SubjectPublicKeyInfo {
            der,
            algorithm: AlgorithmIdentifier {
                oid,
                parameters_der,
            },
            subject_public_key,
        })
    }

    /// Returns raw extensions in encoded order, including duplicates and unknown
    /// critical extensions. The extension payloads are not decoded.
    ///
    /// # Errors
    /// Returns an error if the extension list or an envelope cannot be decoded.
    pub fn extensions(&self) -> Result<Vec<Extension<'_>>, Error> {
        let mut reader = self.extension_reader()?;
        let mut extensions = Vec::new();
        while !reader.is_empty() {
            extensions.push(Extension::read(&mut reader)?);
        }
        Ok(extensions)
    }

    /// Returns the extension with the given object identifier, if present.
    ///
    /// # Errors
    /// Returns an error if an envelope cannot be decoded or `oid` is duplicated.
    pub fn extension(&self, oid: ObjectIdentifier<'_>) -> Result<Option<Extension<'_>>, Error> {
        let mut reader = self.extension_reader()?;
        let mut found = None;
        while !reader.is_empty() {
            let extension = Extension::read(&mut reader)?;
            if extension.oid == oid && found.replace(extension).is_some() {
                return Err(ErrorKind::DuplicateExtension.into());
            }
        }
        Ok(found)
    }

    /// Decodes the Basic Constraints extension, if present.
    ///
    /// # Errors
    /// Returns an error for a malformed or duplicate extension, or a path-length
    /// constraint too large to represent.
    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, Error> {
        self.decode_extension(19, BasicConstraints::from_der)
    }

    /// Decodes the Key Usage extension, if present.
    ///
    /// # Errors
    /// Returns an error for a malformed or duplicate extension.
    pub fn key_usage(&self) -> Result<Option<KeyUsage>, Error> {
        self.decode_extension(15, KeyUsage::from_der)
    }

    /// Returns Extended Key Usage purpose OIDs in encoded order, if present.
    ///
    /// # Errors
    /// Returns an error for a malformed or duplicate extension.
    pub fn extended_key_usage(&self) -> Result<Option<Vec<ObjectIdentifier<'_>>>, Error> {
        self.decode_extension(37, |der| {
            let mut reader = DerReader::sequence(der)?;
            let mut purposes = vec![reader.read(OID)?.oid()?];
            while !reader.is_empty() {
                purposes.push(reader.read(OID)?.oid()?);
            }
            Ok(purposes)
        })
    }

    /// Decodes DNS and IP Subject Alternative Names, if present. Other name
    /// forms are returned as opaque DER elements, not interpreted or matched.
    ///
    /// # Errors
    /// Returns an error for invalid SAN framing, malformed DNS or IP values, or
    /// a duplicate extension.
    pub fn subject_alt_names(&self) -> Result<Option<Vec<GeneralName<'_>>>, Error> {
        self.decode_extension(17, |der| {
            let mut reader = DerReader::sequence(der)?;
            let mut names = vec![GeneralName::read(&mut reader)?];
            while !reader.is_empty() {
                names.push(GeneralName::read(&mut reader)?);
            }
            Ok(names)
        })
    }

    // Verification receives a fresh object with no aliases into `self`.
    pub(super) fn parse_native(&self) -> Result<LcPtr<X509>, Error> {
        let _errors = ErrorScope::new();
        decode_native(self.as_der())
    }

    // Locate fields on demand, without decoding the other signed fields or
    // re-encoding an EVP_PKEY (which could lose algorithm restrictions).
    fn tbs(&self) -> Result<DerReader<'_>, Error> {
        let mut cert = DerReader::sequence(self.as_der())?;
        let mut tbs = cert.read(SEQUENCE)?.reader();
        tbs.optional(CONTEXT | CONSTRUCTED)?; // version
        Ok(tbs)
    }

    fn issuer_reader(&self) -> Result<DerReader<'_>, Error> {
        let mut tbs = self.tbs()?;
        tbs.read(INTEGER)?; // serial number
        tbs.read(SEQUENCE)?; // signature algorithm
        Ok(tbs)
    }

    fn spki_reader(&self) -> Result<DerReader<'_>, Error> {
        let mut tbs = self.issuer_reader()?;
        tbs.read(SEQUENCE)?; // issuer
        tbs.read(SEQUENCE)?; // validity
        tbs.read(SEQUENCE)?; // subject
        Ok(tbs)
    }

    fn spki_der(&self) -> Result<&[u8], Error> {
        Ok(self.spki_reader()?.read(SEQUENCE)?.der)
    }

    fn extension_reader(&self) -> Result<DerReader<'_>, Error> {
        let mut tbs = self.spki_reader()?;
        tbs.read(SEQUENCE)?; // SPKI
        tbs.optional(CONTEXT | 1)?; // issuerUniqueID
        tbs.optional(CONTEXT | 2)?; // subjectUniqueID
        let extensions = tbs.optional(CONTEXT | CONSTRUCTED | 3)?;
        tbs.finish()?;
        extensions.map_or(Ok(DerReader(&[])), |value| DerReader::sequence(value.value))
    }

    fn decode_extension<'a, T>(
        &'a self,
        id: u8,
        decode: impl FnOnce(&'a [u8]) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        // The typed extensions here are in the id-ce (2.5.29) OID arc.
        self.extension(ObjectIdentifier(&[0x55, 0x1d, id]))?
            .map(|ext| decode(ext.value))
            .transpose()
    }
}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificate")
            .field("der_len", &self.0.len())
            .finish_non_exhaustive()
    }
}

// The caller owns the error scope for the entire native operation.
fn decode_native(der: &[u8]) -> Result<LcPtr<X509>, Error> {
    let len = c_long::try_from(der.len()).map_err(|_| ErrorKind::LimitExceeded)?;
    let mut cursor = der.as_ptr();
    // The cursor starts at a read-only `len`-byte buffer. A null output requests
    // a fresh X509 that owns its contents independently of the input.
    let x509 = LcPtr::new(unsafe { d2i_X509(null_mut(), &mut cursor, len) }).map_err(|()| {
        match ERR_GET_REASON(unsafe { ERR_peek_error() }) {
            ERR_R_MALLOC_FAILURE | ERR_R_INTERNAL_ERROR => ErrorKind::BackendFailure,
            _ => ErrorKind::MalformedInput,
        }
    })?;
    if cursor != der.as_ptr().wrapping_add(der.len()) {
        return Err(ErrorKind::MalformedInput.into());
    }
    Ok(x509)
}

/// Validity bounds in signed seconds since the Unix epoch (UTC).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Validity {
    /// The start of the validity period.
    pub not_before: i64,
    /// The end of the validity period.
    pub not_after: i64,
}

/// An ASN.1 object identifier, whether or not it is known to AWS-LC.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ObjectIdentifier<'a>(&'a [u8]);

impl<'a> ObjectIdentifier<'a> {
    /// Creates an object identifier from the DER value octets, without the tag and length.
    ///
    /// # Errors
    /// Returns an error if `value` is not a DER-encoded OID value.
    pub fn from_der_value(value: &'a [u8]) -> Result<Self, Error> {
        if unsafe { CBS_is_valid_asn1_oid(&build_CBS(value)) } != 1 {
            return Err(ErrorKind::InvalidParameter.into());
        }
        Ok(Self(value))
    }

    /// Returns the DER value octets, without the tag and length.
    #[must_use]
    pub fn as_der_value(&self) -> &'a [u8] {
        self.0
    }

    /// Returns a dotted-decimal representation, such as `2.5.29.19`.
    ///
    /// # Errors
    /// Returns an error if AWS-LC cannot convert the OID, for example if a
    /// component is too large. The original octets remain available.
    pub fn to_dotted_decimal(&self) -> Result<String, Error> {
        let _errors = ErrorScope::new();
        let owned = LcPtr::<u8>::new(unsafe { CBS_asn1_oid_to_text(&build_CBS(self.0)).cast() })
            .map_err(|()| ErrorKind::BackendFailure)?;
        // AWS-LC returns a NUL-terminated string on success.
        let text = unsafe { CStr::from_ptr(owned.as_const_ptr().cast()) };
        Ok(text.to_str().map_err(|_| ErrorKind::BackendFailure)?.into())
    }
}

/// An algorithm OID and its uninterpreted ASN.1 parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct AlgorithmIdentifier<'a> {
    /// The algorithm OID, even if the algorithm is unknown or unsupported.
    pub oid: ObjectIdentifier<'a>,
    /// The whole parameters element, distinguishing absence from explicit `NULL`.
    pub parameters_der: Option<&'a [u8]>,
}

/// A view of the original `SubjectPublicKeyInfo` and its outer fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubjectPublicKeyInfo<'a> {
    der: &'a [u8],
    algorithm: AlgorithmIdentifier<'a>,
    subject_public_key: BitString<'a>,
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Returns the original SPKI DER, including the algorithm parameters.
    #[must_use]
    pub fn as_der(&self) -> &'a [u8] {
        self.der
    }

    /// Returns the SPKI algorithm identifier.
    #[must_use]
    pub fn algorithm(&self) -> AlgorithmIdentifier<'a> {
        self.algorithm
    }

    /// Returns the encoded key bits, without decoding the algorithm-specific contents.
    #[must_use]
    pub fn subject_public_key(&self) -> BitString<'a> {
        self.subject_public_key
    }
}

/// A packed ASN.1 BIT STRING with the unused-bit count kept separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitString<'a> {
    bytes: &'a [u8],
    unused_bits: u8,
}

impl<'a> BitString<'a> {
    /// Returns the packed bits, excluding the unused-bit count octet.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns the number of unused low bits in the final octet.
    #[must_use]
    pub fn unused_bits(&self) -> u8 {
        self.unused_bits
    }

    /// Returns the number of meaningful bits, excluding padding.
    #[must_use]
    pub fn bit_len(&self) -> usize {
        self.bytes.len() * 8 - usize::from(self.unused_bits)
    }
}

/// An X.509 Name and its RDNs in encoded order. Not for identity comparison.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DistinguishedName<'a> {
    der: &'a [u8],
    rdns: Vec<RelativeDistinguishedName<'a>>,
}

impl<'a> DistinguishedName<'a> {
    /// Returns the complete original Name DER.
    #[must_use]
    pub fn as_der(&self) -> &'a [u8] {
        self.der
    }

    /// Returns the RDNs in encoded order.
    #[must_use]
    pub fn rdns(&self) -> &[RelativeDistinguishedName<'a>] {
        &self.rdns
    }

    fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut name = DerReader::sequence(der)?;
        let mut rdns = Vec::new();
        while !name.is_empty() {
            let mut set = name.read(SET)?.reader();
            let mut attributes = vec![NameAttribute::read(&mut set)?];
            while !set.is_empty() {
                attributes.push(NameAttribute::read(&mut set)?);
            }
            rdns.push(RelativeDistinguishedName(attributes));
        }
        Ok(Self { der, rdns })
    }
}

/// The attributes in a relative distinguished name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelativeDistinguishedName<'a>(Vec<NameAttribute<'a>>);

impl<'a> RelativeDistinguishedName<'a> {
    /// Returns the attributes in encoded order.
    #[must_use]
    pub fn attributes(&self) -> &[NameAttribute<'a>] {
        &self.0
    }
}

/// A distinguished-name attribute. The raw value is always available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameAttribute<'a> {
    oid: ObjectIdentifier<'a>,
    value: DerElement<'a>,
}

impl<'a> NameAttribute<'a> {
    /// Returns the attribute type OID.
    #[must_use]
    pub fn oid(&self) -> ObjectIdentifier<'a> {
        self.oid
    }

    /// Returns the encoded value, including its tag and length.
    #[must_use]
    pub fn value_der(&self) -> &'a [u8] {
        self.value.der
    }

    /// Returns the value contents, without its tag or length.
    #[must_use]
    pub fn value_bytes(&self) -> &'a [u8] {
        self.value.value
    }

    /// Interprets common ASN.1 string types as UTF-8 without normalization.
    /// Returns `None` for other types, including `TeletexString`.
    ///
    /// # Errors
    /// Returns an error if the named string encoding cannot be decoded.
    pub fn as_utf8(&self) -> Result<Option<Cow<'a, str>>, Error> {
        let value = self.value.value;
        let text = match self.value.tag {
            12 => core::str::from_utf8(value)
                .map_err(|_| ErrorKind::MalformedInput)?
                .into(),
            18 | 19 | 22 | 26 => ascii(value)?.into(), // Numeric, Printable, IA5 and Visible
            28 => wide_string(value, u32::from_be_bytes)?.into(), // UniversalString
            30 => wide_string(value, |bytes| u32::from(u16::from_be_bytes(bytes)))?.into(), // BMPString
            _ => return Ok(None),
        };
        Ok(Some(text))
    }

    fn read(reader: &mut DerReader<'a>) -> Result<Self, Error> {
        let mut attribute = reader.read(SEQUENCE)?.reader();
        let oid = attribute.read(OID)?.oid()?;
        let value = attribute.next()?;
        attribute.finish()?;
        Ok(Self { oid, value })
    }
}

fn wide_string<const N: usize>(
    bytes: &[u8],
    code_point: impl Fn([u8; N]) -> u32,
) -> Result<String, Error> {
    let mut chunks = bytes.chunks_exact(N);
    if !chunks.remainder().is_empty() {
        return Err(ErrorKind::MalformedInput.into());
    }
    chunks.try_fold(String::new(), |mut text, bytes| {
        let unit = bytes.try_into().map_err(|_| ErrorKind::MalformedInput)?;
        text.push(char::from_u32(code_point(unit)).ok_or(ErrorKind::MalformedInput)?);
        Ok(text)
    })
}

fn ascii(value: &[u8]) -> Result<&str, Error> {
    if !value.is_ascii() {
        return Err(ErrorKind::MalformedInput.into());
    }
    core::str::from_utf8(value).map_err(|_| ErrorKind::MalformedInput.into())
}

/// An X.509 extension envelope with its uninterpreted value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Extension<'a> {
    /// The extension OID.
    pub oid: ObjectIdentifier<'a>,
    /// Whether the extension is marked critical.
    pub critical: bool,
    /// The contents of the `extnValue` OCTET STRING, without its tag and length.
    pub value: &'a [u8],
}

impl<'a> Extension<'a> {
    fn read(reader: &mut DerReader<'a>) -> Result<Self, Error> {
        let mut extension = reader.read(SEQUENCE)?.reader();
        let oid = extension.read(OID)?.oid()?;
        let critical = extension.boolean_or_false()?;
        let value = extension.read(OCTET_STRING)?.value;
        extension.finish()?;
        Ok(Self {
            oid,
            critical,
            value,
        })
    }
}

/// The decoded Basic Constraints certificate extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct BasicConstraints {
    /// The `cA` flag. This does not by itself authorize the certificate as a CA.
    pub ca: bool,
    /// The encoded `pathLenConstraint`, if present.
    pub path_len_constraint: Option<u64>,
}

impl BasicConstraints {
    fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut constraints = DerReader::sequence(der)?;
        let ca = constraints.boolean_or_false()?;
        let path_len_constraint = constraints
            .optional(INTEGER)?
            .map(|element| {
                let value = element.value;
                let mut negative = 0;
                if unsafe { CBS_is_valid_asn1_integer(&build_CBS(value), &mut negative) } != 1
                    || negative != 0
                {
                    return Err(ErrorKind::MalformedInput);
                }
                let unsigned = value.strip_prefix(&[0]).unwrap_or(value);
                if unsigned.len() > core::mem::size_of::<u64>() {
                    return Err(ErrorKind::LimitExceeded);
                }
                Ok(unsigned
                    .iter()
                    .fold(0_u64, |n, byte| (n << 8) | u64::from(*byte)))
            })
            .transpose()?;
        constraints.finish()?;
        Ok(Self {
            ca,
            path_len_constraint,
        })
    }
}

/// Key Usage bits. Bit `n` in [`Self::bits`] represents named Key Usage bit `n`.
/// Combine usages with `|`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyUsage(u16);

impl KeyUsage {
    /// The `digitalSignature` bit.
    pub const DIGITAL_SIGNATURE: Self = Self(1 << 0);
    /// The `contentCommitment` (also called `nonRepudiation`) bit.
    pub const CONTENT_COMMITMENT: Self = Self(1 << 1);
    /// The `keyEncipherment` bit.
    pub const KEY_ENCIPHERMENT: Self = Self(1 << 2);
    /// The `dataEncipherment` bit.
    pub const DATA_ENCIPHERMENT: Self = Self(1 << 3);
    /// The `keyAgreement` bit.
    pub const KEY_AGREEMENT: Self = Self(1 << 4);
    /// The `keyCertSign` bit.
    pub const KEY_CERT_SIGN: Self = Self(1 << 5);
    /// The `cRLSign` bit.
    pub const CRL_SIGN: Self = Self(1 << 6);
    /// The `encipherOnly` bit.
    pub const ENCIPHER_ONLY: Self = Self(1 << 7);
    /// The `decipherOnly` bit.
    pub const DECIPHER_ONLY: Self = Self(1 << 8);

    /// Returns the named bits as a mask.
    #[must_use]
    pub fn bits(&self) -> u16 {
        self.0
    }

    /// Returns whether all bits in `usage` are set.
    #[must_use]
    pub fn contains(&self, usage: Self) -> bool {
        self.0 & usage.0 == usage.0
    }

    fn from_der(der: &[u8]) -> Result<Self, Error> {
        let bits = DerReader::single(der, BIT_STRING)?.bit_string()?;
        if bits.bit_len() > 9
            || !bits
                .bytes
                .last()
                .is_some_and(|last| last.trailing_zeros() == u32::from(bits.unused_bits))
        {
            // KeyUsage is a named bit list with at least one set bit.
            return Err(ErrorKind::MalformedInput.into());
        }
        let mut bytes = [0; 2];
        for (out, byte) in bytes.iter_mut().zip(bits.bytes) {
            *out = byte.reverse_bits();
        }
        Ok(Self(u16::from_le_bytes(bytes)))
    }
}

impl core::ops::BitOr for KeyUsage {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A Subject Alternative Name for inspection only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum GeneralName<'a> {
    /// A `dNSName` value, without normalization or hostname validation.
    DnsName(&'a str),
    /// An IPv4 or IPv6 address.
    IpAddress(IpAddr),
    /// An uninspected name form, as its entire encoded DER element.
    Other(&'a [u8]),
}

impl<'a> GeneralName<'a> {
    fn read(reader: &mut DerReader<'a>) -> Result<Self, Error> {
        let name = reader.next()?;
        let context = name.tag & !CONSTRUCTED;
        let number = context ^ CONTEXT;
        match (number, name.tag & CONSTRUCTED != 0) {
            (2, false) => Ok(Self::DnsName(ascii(name.value)?)),
            (7, false) => {
                if let Ok(bytes) = <[u8; 4]>::try_from(name.value) {
                    Ok(Self::IpAddress(Ipv4Addr::from(bytes).into()))
                } else if let Ok(bytes) = <[u8; 16]>::try_from(name.value) {
                    Ok(Self::IpAddress(Ipv6Addr::from(bytes).into()))
                } else {
                    Err(ErrorKind::MalformedInput.into())
                }
            }
            (0 | 3 | 4 | 5, true) | (1 | 6 | 8, false) => Ok(Self::Other(name.der)),
            _ => Err(ErrorKind::MalformedInput.into()),
        }
    }
}

const CONSTRUCTED: u32 = CBS_ASN1_CONSTRUCTED as u32;
const CONTEXT: u32 = 0x80 << CBS_ASN1_TAG_SHIFT;
const SEQUENCE: u32 = CBS_ASN1_SEQUENCE as u32;
const SET: u32 = CBS_ASN1_SET as u32;
const OID: u32 = CBS_ASN1_OBJECT as u32;
const OCTET_STRING: u32 = CBS_ASN1_OCTETSTRING as u32;
const BIT_STRING: u32 = CBS_ASN1_BITSTRING as u32;
const INTEGER: u32 = CBS_ASN1_INTEGER as u32;
const BOOLEAN: u32 = CBS_ASN1_BOOLEAN as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DerElement<'a> {
    tag: u32,
    der: &'a [u8],
    value: &'a [u8],
}

impl<'a> DerElement<'a> {
    fn reader(self) -> DerReader<'a> {
        DerReader(self.value)
    }

    fn bit_string(self) -> Result<BitString<'a>, Error> {
        if unsafe { CBS_is_valid_asn1_bitstring(&build_CBS(self.value)) } != 1 {
            return Err(ErrorKind::MalformedInput.into());
        }
        let (&unused_bits, bytes) = self.value.split_first().ok_or(ErrorKind::MalformedInput)?;
        Ok(BitString { bytes, unused_bits })
    }

    fn oid(self) -> Result<ObjectIdentifier<'a>, Error> {
        ObjectIdentifier::from_der_value(self.value).map_err(|_| ErrorKind::MalformedInput.into())
    }
}

// A bounded view used only by inspection. AWS-LC supplies the TLV decoding;
// this reader does not recurse or run as part of certificate acceptance.
struct DerReader<'a>(&'a [u8]);

impl<'a> DerReader<'a> {
    fn single(der: &'a [u8], tag: u32) -> Result<DerElement<'a>, Error> {
        let mut reader = Self(der);
        let element = reader.read(tag)?;
        reader.finish()?;
        Ok(element)
    }

    fn sequence(der: &'a [u8]) -> Result<Self, Error> {
        Ok(Self::single(der, SEQUENCE)?.reader())
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn finish(self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ErrorKind::MalformedInput.into())
        }
    }

    fn next(&mut self) -> Result<DerElement<'a>, Error> {
        let mut cbs = build_CBS(self.0);
        let mut tag = 0;
        let mut header_len = 0;
        // Decode the header with AWS-LC but borrow the element from the Rust
        // input, not from a raw pointer returned by C.
        if unsafe { CBS_get_any_asn1_element(&mut cbs, null_mut(), &mut tag, &mut header_len) } != 1
        {
            return Err(ErrorKind::MalformedInput.into());
        }
        let consumed = self
            .0
            .len()
            .checked_sub(unsafe { CBS_len(&cbs) })
            .ok_or(ErrorKind::BackendFailure)?;
        let der = self.0.get(..consumed).ok_or(ErrorKind::BackendFailure)?;
        let value = der.get(header_len..).ok_or(ErrorKind::BackendFailure)?;
        self.0 = self.0.get(consumed..).ok_or(ErrorKind::BackendFailure)?;
        Ok(DerElement { tag, der, value })
    }

    fn read(&mut self, tag: u32) -> Result<DerElement<'a>, Error> {
        let element = self.next()?;
        if element.tag != tag {
            return Err(ErrorKind::MalformedInput.into());
        }
        Ok(element)
    }

    fn optional(&mut self, tag: u32) -> Result<Option<DerElement<'a>>, Error> {
        (unsafe { CBS_peek_asn1_tag(&build_CBS(self.0), tag) } == 1)
            .then(|| self.read(tag))
            .transpose()
    }

    fn boolean_or_false(&mut self) -> Result<bool, Error> {
        match self.optional(BOOLEAN)?.map(|element| element.value) {
            None | Some([0]) => Ok(false),
            Some([0xff]) => Ok(true),
            _ => Err(ErrorKind::MalformedInput.into()),
        }
    }
}

#[cfg(test)]
#[path = "certificate_tests.rs"]
mod tests;
