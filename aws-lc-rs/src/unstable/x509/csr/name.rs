// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{check, Error, ErrorKind};
use crate::aws_lc::{
    NID_commonName, NID_countryName, NID_localityName, NID_organizationName,
    NID_organizationalUnitName, NID_stateOrProvinceName, X509_NAME_add_entry_by_NID, X509_NAME_new,
    V_ASN1_PRINTABLESTRING, V_ASN1_UTF8STRING, X509_NAME,
};
use crate::ptr::LcPtr;
use core::ffi::c_int;

const MAX_RDNS: usize = 64;

/// An owned subject name for building a CSR, not a view of an inspected certificate or request.
///
/// Each attribute occupies a single-valued relative distinguished name (RDN), in insertion
/// order. The name may be empty, for example when requesting only subject alternative names.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Name(Vec<(NameAttributeType, String)>);

impl Name {
    /// Starts building an empty subject name.
    #[must_use]
    pub fn builder() -> NameBuilder {
        NameBuilder::new()
    }

    pub(super) fn to_native(&self) -> Result<LcPtr<X509_NAME>, Error> {
        let mut name =
            LcPtr::new(unsafe { X509_NAME_new() }).map_err(|()| ErrorKind::BackendFailure)?;
        for (attribute, value) in &self.0 {
            let string_type = match attribute {
                NameAttributeType::Country => V_ASN1_PRINTABLESTRING,
                _ => V_ASN1_UTF8STRING,
            };
            let len = isize::try_from(value.len()).map_err(|_| ErrorKind::LimitExceeded)?;
            // Append a new, single-valued RDN. Input lengths and encodings were checked by add.
            check(unsafe {
                X509_NAME_add_entry_by_NID(
                    name.as_mut_ptr(),
                    attribute.nid(),
                    string_type,
                    value.as_ptr(),
                    len,
                    -1,
                    0,
                )
            })?;
        }
        Ok(name)
    }
}

/// The type of a supported subject name attribute.
///
/// This selects the attribute to add to a [`Name`]. It is not a view of an
/// attribute in an inspected certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NameAttributeType {
    /// Common name (`CN`).
    CommonName,
    /// Country name (`C`), a two-letter uppercase ASCII country code.
    Country,
    /// Locality name (`L`).
    Locality,
    /// State or province name (`ST`).
    StateOrProvince,
    /// Organization name (`O`).
    Organization,
    /// Organizational unit name (`OU`).
    OrganizationalUnit,
}

impl NameAttributeType {
    fn nid(self) -> c_int {
        match self {
            Self::CommonName => NID_commonName,
            Self::Country => NID_countryName,
            Self::Locality => NID_localityName,
            Self::StateOrProvince => NID_stateOrProvinceName,
            Self::Organization => NID_organizationName,
            Self::OrganizationalUnit => NID_organizationalUnitName,
        }
    }

    fn validate(self, value: &str) -> Result<(), Error> {
        if self == Self::Country {
            if value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase()) {
                return Ok(());
            }
            return Err(ErrorKind::InvalidParameter.into());
        }
        // RFC 5280 Appendix A.1 bounds the DirectoryString lengths in characters, not bytes.
        let max_chars = match self {
            Self::Locality | Self::StateOrProvince => 128,
            _ => 64,
        };
        if value.chars().take(max_chars + 1).count() > max_chars {
            return Err(ErrorKind::LimitExceeded.into());
        }
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(ErrorKind::InvalidParameter.into());
        }
        Ok(())
    }
}

/// Builds the owned [`Name`] used as a CSR subject.
#[derive(Clone, Debug, Default)]
pub struct NameBuilder {
    attributes: Vec<(NameAttributeType, String)>,
}

impl NameBuilder {
    /// Starts building an empty subject name.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a subject attribute in a new RDN. Repeated attributes are allowed.
    ///
    /// Country is encoded as a `PrintableString`; all other attributes are encoded as
    /// `UTF8String`.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidParameter`] for an empty value, a control character, or a
    /// country value other than two uppercase ASCII letters. Returns [`ErrorKind::LimitExceeded`]
    /// for more than 64 RDNs or more than the permitted characters per value (128 for locality and
    /// state or province, 64 for common name, organization, and organizational unit).
    pub fn add(mut self, attribute: NameAttributeType, value: &str) -> Result<Self, Error> {
        if self.attributes.len() >= MAX_RDNS {
            return Err(ErrorKind::LimitExceeded.into());
        }
        attribute.validate(value)?;
        self.attributes.push((attribute, value.to_owned()));
        Ok(self)
    }

    /// Returns the subject name, which may be empty.
    #[must_use]
    pub fn build(self) -> Name {
        Name(self.attributes)
    }
}
