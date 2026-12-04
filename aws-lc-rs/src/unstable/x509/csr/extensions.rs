// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{check, Error, ErrorKind};
use crate::aws_lc::{
    ASN1_BIT_STRING_new, ASN1_BIT_STRING_set_bit, ASN1_STRING_set, ASN1_STRING_type_new,
    GENERAL_NAME_new, GENERAL_NAME_set0_value, NID_key_usage, NID_subject_alt_name,
    OPENSSL_sk_new_null, OPENSSL_sk_push, X509V3_EXT_i2d, X509_REQ_add_extensions, ASN1_STRING,
    GENERAL_NAME, GEN_DNS, GEN_EMAIL, GEN_IPADD, GEN_URI, OPENSSL_STACK, V_ASN1_IA5STRING,
    V_ASN1_OCTET_STRING, X509_EXTENSION, X509_REQ,
};
use crate::ptr::{DetachableLcPtr, LcPtr, Pointer};
use core::ffi::{c_int, c_void};
use std::net::IpAddr;

const MAX_ALT_NAMES: usize = 128;
const MAX_IA5_LEN: usize = 2048;

/// A name to include in a requested subject alternative name extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SubjectAltName<'a> {
    /// A DNS name in ASCII form. Use A-labels for internationalized domain names.
    DnsName(&'a str),
    /// An IPv4 or IPv6 address, encoded as its 4 or 16 raw octets.
    IpAddress(IpAddr),
    /// A URI in ASCII form.
    Uri(&'a str),
    /// An RFC 822 email address in ASCII form.
    Rfc822Name(&'a str),
}

/// A purpose to include in a requested key usage extension (RFC 5280).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyUsage {
    /// Digital signatures other than certificate or CRL signatures.
    DigitalSignature = 0,
    /// Commitment to signed content, also called non-repudiation.
    ContentCommitment = 1,
    /// Encipherment of keys.
    KeyEncipherment = 2,
    /// Encipherment of application data directly, without a separate symmetric key.
    DataEncipherment = 3,
    /// Key agreement.
    KeyAgreement = 4,
    /// Certificate signing.
    KeyCertSign = 5,
    /// Certificate revocation list signing.
    CrlSign = 6,
    /// Encipherment only, when used with [`Self::KeyAgreement`].
    EncipherOnly = 7,
    /// Decipherment only, when used with [`Self::KeyAgreement`].
    DecipherOnly = 8,
}

impl KeyUsage {
    const fn mask(self) -> u16 {
        1 << self as u8
    }
}

/// A requested X.509 certificate extension, constructed from typed values.
#[derive(Clone, Debug)]
pub struct Extension {
    critical: bool,
    value: ExtensionValue,
}

#[derive(Clone, Debug)]
enum ExtensionValue {
    SubjectAltName(Vec<AltName>),
    KeyUsage(u16),
}

impl Extension {
    /// Requests one subject alternative name extension containing `names` in order.
    ///
    /// Text values are copied as visible ASCII, without parsing, normalizing, or interpreting
    /// separators. Supply DNS names, URIs, and email addresses in the appropriate ASCII syntax.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidParameter`] for an empty list or an empty or non-visible-ASCII
    /// text value. Returns [`ErrorKind::LimitExceeded`] for more than 128 names or a text value
    /// longer than 2048 bytes.
    pub fn subject_alt_name(names: &[SubjectAltName<'_>], critical: bool) -> Result<Self, Error> {
        if names.is_empty() {
            return Err(ErrorKind::InvalidParameter.into());
        }
        if names.len() > MAX_ALT_NAMES {
            return Err(ErrorKind::LimitExceeded.into());
        }
        let names = names
            .iter()
            .copied()
            .map(AltName::new)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            critical,
            value: ExtensionValue::SubjectAltName(names),
        })
    }

    /// Requests one key usage extension with the given usages. Repeated usages set the same bit.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidParameter`] if no usage is provided or if encipher-only or
    /// decipher-only is requested without key agreement.
    pub fn key_usage(usages: &[KeyUsage], critical: bool) -> Result<Self, Error> {
        let bits = usages.iter().fold(0, |bits, usage| bits | usage.mask());
        let agreement_only = KeyUsage::EncipherOnly.mask() | KeyUsage::DecipherOnly.mask();
        if bits == 0 || (bits & agreement_only != 0 && bits & KeyUsage::KeyAgreement.mask() == 0) {
            return Err(ErrorKind::InvalidParameter.into());
        }
        Ok(Self {
            critical,
            value: ExtensionValue::KeyUsage(bits),
        })
    }

    pub(super) fn nid(&self) -> c_int {
        match self.value {
            ExtensionValue::SubjectAltName(_) => NID_subject_alt_name,
            ExtensionValue::KeyUsage(_) => NID_key_usage,
        }
    }

    fn to_native(&self) -> Result<LcPtr<X509_EXTENSION>, Error> {
        let nid = self.nid();
        let critical = c_int::from(self.critical);
        // X509V3_EXT_i2d encodes the supplied value without taking ownership of it.
        let extension = match &self.value {
            ExtensionValue::SubjectAltName(names) => {
                let mut names = names
                    .iter()
                    .map(AltName::to_native)
                    .collect::<Result<Vec<_>, _>>()?;
                with_stack(&mut names, |stack| {
                    LcPtr::new(unsafe { X509V3_EXT_i2d(nid, critical, stack.cast()) })
                        .map_err(|()| ErrorKind::BackendFailure.into())
                })?
            }
            ExtensionValue::KeyUsage(bits) => {
                let mut value = LcPtr::<ASN1_STRING>::new(unsafe { ASN1_BIT_STRING_new() })
                    .map_err(|()| ErrorKind::BackendFailure)?;
                for bit in 0..=KeyUsage::DecipherOnly as c_int {
                    if bits & (1 << bit) != 0 {
                        check(unsafe { ASN1_BIT_STRING_set_bit(value.as_mut_ptr(), bit, 1) })?;
                    }
                }
                LcPtr::new(unsafe { X509V3_EXT_i2d(nid, critical, value.as_mut_ptr().cast()) })
                    .map_err(|()| ErrorKind::BackendFailure)?
            }
        };
        Ok(extension)
    }
}

#[derive(Clone, Debug)]
struct AltName {
    kind: c_int,
    bytes: Vec<u8>,
}

impl AltName {
    fn new(name: SubjectAltName<'_>) -> Result<Self, Error> {
        match name {
            SubjectAltName::DnsName(s) => Self::ia5(GEN_DNS, s),
            SubjectAltName::Uri(s) => Self::ia5(GEN_URI, s),
            SubjectAltName::Rfc822Name(s) => Self::ia5(GEN_EMAIL, s),
            SubjectAltName::IpAddress(ip) => Ok(Self {
                kind: GEN_IPADD,
                bytes: match ip {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                },
            }),
        }
    }

    fn ia5(kind: c_int, value: &str) -> Result<Self, Error> {
        if value.len() > MAX_IA5_LEN {
            return Err(ErrorKind::LimitExceeded.into());
        }
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ErrorKind::InvalidParameter.into());
        }
        Ok(Self {
            kind,
            bytes: value.as_bytes().to_vec(),
        })
    }

    fn to_native(&self) -> Result<LcPtr<GENERAL_NAME>, Error> {
        let mut name =
            LcPtr::new(unsafe { GENERAL_NAME_new() }).map_err(|()| ErrorKind::BackendFailure)?;
        let string_type = if self.kind == GEN_IPADD {
            V_ASN1_OCTET_STRING
        } else {
            V_ASN1_IA5STRING
        };
        let mut value = DetachableLcPtr::new(unsafe { ASN1_STRING_type_new(string_type) })
            .map_err(|()| ErrorKind::BackendFailure)?;
        let len = isize::try_from(self.bytes.len()).map_err(|_| ErrorKind::LimitExceeded)?;
        check(unsafe { ASN1_STRING_set(value.as_mut_ptr(), self.bytes.as_ptr().cast(), len) })?;
        // The GeneralName owns the string from this point on and frees it on drop.
        unsafe { GENERAL_NAME_set0_value(name.as_mut_ptr(), self.kind, value.detach().cast()) };
        Ok(name)
    }
}

pub(super) fn add_to_request(
    request: &mut LcPtr<X509_REQ>,
    extensions: &[Extension],
) -> Result<(), Error> {
    if extensions.is_empty() {
        return Ok(());
    }
    let mut extensions = extensions
        .iter()
        .map(Extension::to_native)
        .collect::<Result<Vec<_>, _>>()?;
    with_stack(&mut extensions, |stack| {
        check(unsafe { X509_REQ_add_extensions(request.as_mut_ptr(), stack.cast()) })
    })
}

// The stack borrows its elements and is destroyed before the owners can drop them, including
// when a push fails. Both native consumers encode their input rather than retaining the stack.
fn with_stack<T, R>(
    elements: &mut [LcPtr<T>],
    f: impl FnOnce(*mut OPENSSL_STACK) -> Result<R, Error>,
) -> Result<R, Error>
where
    *mut T: Pointer<T = T>,
{
    let mut stack = LcPtr::<OPENSSL_STACK>::new(unsafe { OPENSSL_sk_new_null() })
        .map_err(|()| ErrorKind::BackendFailure)?;
    for element in elements {
        if unsafe { OPENSSL_sk_push(stack.as_mut_ptr(), element.as_mut_ptr().cast::<c_void>()) }
            == 0
        {
            return Err(ErrorKind::BackendFailure.into());
        }
    }
    f(stack.as_mut_ptr())
}
