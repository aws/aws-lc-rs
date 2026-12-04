// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use crate::aws_lc::{
    X509_V_ERR_CA_KEY_TOO_SMALL, X509_V_ERR_CA_MD_TOO_WEAK, X509_V_ERR_CERT_CHAIN_TOO_LONG,
    X509_V_ERR_CERT_HAS_EXPIRED, X509_V_ERR_CERT_NOT_YET_VALID, X509_V_ERR_CERT_REJECTED,
    X509_V_ERR_CERT_SIGNATURE_FAILURE, X509_V_ERR_CERT_UNTRUSTED,
    X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT, X509_V_ERR_EC_KEY_EXPLICIT_PARAMS,
    X509_V_ERR_EE_KEY_TOO_SMALL, X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD,
    X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD, X509_V_ERR_EXCLUDED_VIOLATION,
    X509_V_ERR_HOSTNAME_MISMATCH, X509_V_ERR_INVALID_CA, X509_V_ERR_INVALID_EXTENSION,
    X509_V_ERR_INVALID_POLICY_EXTENSION, X509_V_ERR_INVALID_PURPOSE,
    X509_V_ERR_IP_ADDRESS_MISMATCH, X509_V_ERR_KEYUSAGE_NO_CERTSIGN,
    X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE, X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS,
    X509_V_ERR_NO_EXPLICIT_POLICY, X509_V_ERR_PATH_LENGTH_EXCEEDED, X509_V_ERR_PERMITTED_VIOLATION,
    X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, X509_V_ERR_SUBTREE_MINMAX,
    X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY, X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE,
    X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
    X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE, X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION,
    X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX, X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE,
    X509_V_ERR_UNSUPPORTED_NAME_SYNTAX, X509_V_UNABLE_TO_GET_CERTS_PUBLIC_KEY,
};
use core::fmt;

/// Category of a certificate verification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationErrorKind {
    /// The selected path did not terminate at a configured trust anchor.
    Untrusted,
    /// A selected certificate is not valid yet at the requested time.
    NotYetValid,
    /// A selected certificate is expired at the requested time.
    Expired,
    /// The target did not have a matching subject alternative name.
    NameMismatch,
    /// A selected certificate is not valid for the requested use.
    InvalidPurpose,
    /// A certificate in an issuer position cannot act as a CA, or the target is a CA.
    InvalidCa,
    /// A path exceeded the configured depth or a certificate's path length limit.
    PathLengthExceeded,
    /// A selected certificate has a critical extension that was not processed.
    CriticalExtension,
    /// An input uses unsupported name constraints, or the path violates them.
    NameConstraintViolation,
    /// A certificate signature could not be verified.
    InvalidSignature,
    /// A selected certificate uses an unsupported public key or signature algorithm.
    UnsupportedAlgorithm,
    /// An input certificate has invalid fields or extensions.
    InvalidCertificate,
    /// A verification parameter was invalid (for example, an out-of-range time).
    InvalidParameter,
    /// A verification resource limit was exceeded.
    LimitExceeded,
    /// The cryptographic backend could not complete verification.
    BackendFailure,
}

/// A failure to verify a certificate path.
///
/// The reported category is one reason for failure, not a complete diagnosis of
/// the input. AWS-LC may report a failure before the additional policy checks
/// run. Depth, when present, is zero for the target and increases toward the
/// issuer that terminated the attempted path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationError {
    kind: VerificationErrorKind,
    depth: Option<usize>,
}

impl VerificationError {
    pub(super) fn new(kind: VerificationErrorKind) -> Self {
        Self { kind, depth: None }
    }

    pub(super) fn at_depth(kind: VerificationErrorKind, depth: usize) -> Self {
        Self {
            kind,
            depth: Some(depth),
        }
    }

    pub(super) fn from_native_error(code: i32, depth: Option<usize>) -> Self {
        use VerificationErrorKind::{
            BackendFailure, CriticalExtension, Expired, InvalidCa, InvalidCertificate,
            InvalidPurpose, InvalidSignature, NameConstraintViolation, NameMismatch, NotYetValid,
            PathLengthExceeded, UnsupportedAlgorithm, Untrusted,
        };

        let kind = match code {
            X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
            | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
            | X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
            | X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
            | X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
            | X509_V_ERR_CERT_UNTRUSTED
            | X509_V_ERR_CERT_REJECTED => Untrusted,
            X509_V_ERR_CERT_NOT_YET_VALID => NotYetValid,
            X509_V_ERR_CERT_HAS_EXPIRED => Expired,
            X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH => NameMismatch,
            X509_V_ERR_INVALID_PURPOSE | X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE => InvalidPurpose,
            X509_V_ERR_INVALID_CA | X509_V_ERR_KEYUSAGE_NO_CERTSIGN => InvalidCa,
            X509_V_ERR_PATH_LENGTH_EXCEEDED | X509_V_ERR_CERT_CHAIN_TOO_LONG => PathLengthExceeded,
            X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION => CriticalExtension,
            X509_V_ERR_PERMITTED_VIOLATION
            | X509_V_ERR_EXCLUDED_VIOLATION
            | X509_V_ERR_SUBTREE_MINMAX
            | X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE
            | X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX
            | X509_V_ERR_UNSUPPORTED_NAME_SYNTAX
            | X509_V_ERR_NAME_CONSTRAINTS_WITHOUT_SANS => NameConstraintViolation,
            X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE | X509_V_ERR_CERT_SIGNATURE_FAILURE => {
                InvalidSignature
            }
            X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY
            | X509_V_UNABLE_TO_GET_CERTS_PUBLIC_KEY
            | X509_V_ERR_EE_KEY_TOO_SMALL
            | X509_V_ERR_CA_KEY_TOO_SMALL
            | X509_V_ERR_CA_MD_TOO_WEAK
            | X509_V_ERR_EC_KEY_EXPLICIT_PARAMS => UnsupportedAlgorithm,
            X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD
            | X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD
            | X509_V_ERR_INVALID_EXTENSION
            | X509_V_ERR_INVALID_POLICY_EXTENSION
            | X509_V_ERR_NO_EXPLICIT_POLICY => InvalidCertificate,
            _ => BackendFailure,
        };
        Self { kind, depth }
    }

    /// Returns the category of this failure.
    #[must_use]
    pub fn kind(&self) -> VerificationErrorKind {
        self.kind
    }

    /// Returns the zero-based certificate depth, when known.
    #[must_use]
    pub fn depth(&self) -> Option<usize> {
        self.depth
    }
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "certificate verification failed: {:?}", self.kind)?;
        if let Some(depth) = self.depth {
            write!(f, " at depth {depth}")?;
        }
        Ok(())
    }
}

impl std::error::Error for VerificationError {}
