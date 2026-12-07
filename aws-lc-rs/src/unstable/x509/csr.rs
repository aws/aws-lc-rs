// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Generate and sign PKCS#10 certificate signing requests (CSRs).
//!
//! The request contains the public key and proves possession of its private key. Requested
//! names and extensions are inputs to the issuer; the issuer decides what goes into the
//! certificate.
//!
//! # Example: P-521 with SHA-512
//!
//! ```
//! use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P521_SHA512_FIXED_SIGNING};
//! use aws_lc_rs::unstable::x509::csr::{
//!     CsrBuilder, CsrSigningKey, Name, NameAttributeType, RequestedExtension, SubjectAltName,
//! };
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let key = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING)?;
//! let subject = Name::builder()
//!     .add(NameAttributeType::CommonName, "example.com")?
//!     .build();
//! let mut builder = CsrBuilder::new(subject);
//! builder.add_extension(RequestedExtension::subject_alt_name(
//!     &[SubjectAltName::DnsName("example.com")],
//!     false,
//! )?)?;
//! let csr = builder.sign(CsrSigningKey::ecdsa(&key))?;
//! let pem = csr.to_pem()?;
//! assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
//! # Ok(())
//! # }
//! ```

mod extensions;
mod name;
mod signing;

pub use extensions::{RequestedExtension, SubjectAltName};
pub use name::{Name, NameAttributeType, NameBuilder};
pub use signing::CsrSigningKey;

use super::{pem, Error, ErrorKind, ErrorScope};
use crate::aws_lc::{i2d_X509_REQ, X509_REQ_new, X509_REQ_set_subject_name, X509_REQ_set_version};
use crate::ptr::LcPtr;
use core::ffi::c_int;
use core::ptr::null_mut;

/// A signed PKCS#10 request. It contains no private key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Csr(Vec<u8>);

impl Csr {
    /// Returns the DER encoding of the signed request.
    #[must_use]
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// Returns the owned DER encoding of the signed request.
    #[must_use]
    pub fn into_der(self) -> Vec<u8> {
        self.0
    }

    /// Encodes the signed request as PEM with the `CERTIFICATE REQUEST` label.
    ///
    /// # Errors
    /// Returns an error if the request cannot be PEM-encoded.
    pub fn to_pem(&self) -> Result<String, Error> {
        pem::encode("CERTIFICATE REQUEST", self.as_der())
    }
}

/// Builds a PKCS#10 request with the given subject and optional requested extensions.
#[derive(Debug)]
pub struct CsrBuilder {
    subject: Name,
    extensions: Vec<RequestedExtension>,
}

impl CsrBuilder {
    /// Creates a request builder with no requested extensions.
    #[must_use]
    pub fn new(subject: Name) -> Self {
        Self {
            subject,
            extensions: Vec::new(),
        }
    }

    /// Adds a requested certificate extension. All requested extensions are encoded together in
    /// a single `extensionRequest` attribute.
    ///
    /// # Errors
    /// Returns [`ErrorKind::DuplicateExtension`] if an extension of this type is already present.
    pub fn add_extension(&mut self, extension: RequestedExtension) -> Result<&mut Self, Error> {
        if self.extensions.iter().any(|e| e.nid() == extension.nid()) {
            return Err(ErrorKind::DuplicateExtension.into());
        }
        self.extensions.push(extension);
        Ok(self)
    }

    /// Consumes the builder and signs the request with `key`, including its public key.
    ///
    /// Only SHA-224, SHA-256, SHA-384, and SHA-512 are supported for signing.
    ///
    /// # Errors
    /// Returns [`ErrorKind::UnsupportedAlgorithm`] for an unsupported key type or digest,
    /// [`ErrorKind::InvalidParameter`] for an unsupported PSS salt length, or an error if the
    /// request cannot be constructed or signed.
    ///
    /// ```compile_fail,E0382
    /// # use aws_lc_rs::unstable::x509::csr::{CsrBuilder, CsrSigningKey, Name, RequestedExtension};
    /// # fn attempt_to_modify(key: CsrSigningKey<'_>, extension: RequestedExtension) {
    /// let mut builder = CsrBuilder::new(Name::default());
    /// let _request = builder.sign(key);
    /// builder.add_extension(extension).unwrap(); // The builder was moved.
    /// # }
    /// ```
    pub fn sign(self, key: CsrSigningKey<'_>) -> Result<Csr, Error> {
        let _scope = ErrorScope::new();
        let mut request =
            LcPtr::new(unsafe { X509_REQ_new() }).map_err(|()| ErrorKind::BackendFailure)?;
        let mut subject = self.subject.to_native()?;
        // PKCS#10 version 1 is encoded as zero.
        check(unsafe { X509_REQ_set_version(request.as_mut_ptr(), 0) })?;
        check(unsafe { X509_REQ_set_subject_name(request.as_mut_ptr(), subject.as_mut_ptr()) })?;
        extensions::add_to_request(&mut request, &self.extensions)?;
        key.sign_request(&mut request)?;

        // With a null output pointer, i2d allocates the buffer with OPENSSL_malloc.
        let mut der = null_mut();
        let len = unsafe { i2d_X509_REQ(request.as_mut_ptr(), &mut der) };
        let der = LcPtr::new(der).map_err(|()| ErrorKind::BackendFailure)?;
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::BackendFailure)?;
        Ok(Csr(unsafe { der.as_slice(len) }.to_vec()))
    }
}

fn check(result: c_int) -> Result<(), Error> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorKind::BackendFailure.into())
    }
}

#[cfg(test)]
mod tests;
