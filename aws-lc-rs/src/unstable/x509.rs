// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! X.509 certificate inspection, explicitly configured path validation, and PKCS#10 requests.
//!
//! Parsing a [`Certificate`] establishes neither trust nor authorization. Use
//! [`verify::TrustStore::verify`] to validate a path for a particular purpose
//! and time. Use [`csr`] to request a certificate for an existing signing key.
//!
//! # Ownership and security boundaries
//!
//! A certificate retains its input bytes, not a re-encoding from a native
//! object. Complete consumption is not proof of canonical DER. Field inspection
//! can reject encodings the native certificate decoder accepts. A future parser
//! can use the same public types without accepting exactly the same inputs.
//!
//! Certificates and trust snapshots share immutable Rust data, never an `X509`
//! or a native store. Each verification reparses its inputs into private native
//! objects. This costs allocations and parsing time but allows parallel verification
//! without sharing mutable native caches or locking an entire store. The native
//! context borrows the inputs; the result retains Rust-owned certificates.
//!
//! Register anchors and application metadata together and publish a new snapshot
//! on rotation or deregistration. A path identifies the exact configured anchor
//! selected in this snapshot, not the only possible path. Avoid or explicitly
//! resolve overlapping anchors with different privileges. Verification does not
//! confer a role, invalidate existing sessions, or establish revocation status.
//!
//! This module does not issue certificates, fetch issuers, check CRLs/OCSP, or
//! implement external signing or a key exchange protocol. For PKCS#10 signing
//! with a P-521 key see the [CSR example](csr).

#![doc = include_str!("x509/examples.md")]

pub mod certificate;
pub mod csr;
mod pem;
pub mod verify;

pub use certificate::Certificate;
pub use pem::parse_pem_certificates;

use core::fmt;

const MAX_CERT_DER: usize = 64 * 1024;

/// The category of a certificate parsing, registration, inspection or signing error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Data is missing, malformed, or has unexpected trailing content.
    MalformedInput,
    /// The operation does not support the specified algorithm.
    UnsupportedAlgorithm,
    /// A native operation or allocation failed.
    BackendFailure,
    /// An input or resource exceeds a supported limit.
    LimitExceeded,
    /// More than one extension has the same object identifier.
    DuplicateExtension,
    /// An anchor with the same retained encoding is already registered.
    DuplicateAnchor,
    /// An argument is invalid or incompatible with the requested operation.
    InvalidParameter,
}

/// An error from a certificate or CSR operation. For path validation see [`verify::VerificationError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(ErrorKind);

impl Error {
    /// Returns the category of this error without exposing backend-specific codes.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.0
    }
}

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self(kind)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ErrorKind::MalformedInput => "malformed X.509 input",
            ErrorKind::UnsupportedAlgorithm => "unsupported cryptographic algorithm",
            ErrorKind::BackendFailure => "cryptographic backend operation failed",
            ErrorKind::LimitExceeded => "X.509 resource limit exceeded",
            ErrorKind::DuplicateExtension => "duplicate extension",
            ErrorKind::DuplicateAnchor => "duplicate trust anchor",
            ErrorKind::InvalidParameter => "invalid X.509 parameter",
        })
    }
}

impl std::error::Error for Error {}

// AWS-LC's error queue is thread-local. Don't classify using old entries or leave
// internal failures (including recoverable parser errors) for the next operation.
struct ErrorScope;

impl ErrorScope {
    fn new() -> Self {
        crate::init();
        unsafe { crate::aws_lc::ERR_clear_error() };
        Self
    }
}

impl Drop for ErrorScope {
    fn drop(&mut self) {
        unsafe { crate::aws_lc::ERR_clear_error() };
    }
}
