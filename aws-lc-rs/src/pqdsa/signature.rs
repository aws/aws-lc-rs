// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use crate::aws_lc::EVP_PKEY;
use crate::buffer::Buffer;
use crate::digest::Digest;
use crate::encoding::{AsDer, PublicKeyX509Der};
#[cfg(feature = "unstable")]
use crate::error::KeyRejected;
use crate::error::Unspecified;
use crate::evp_pkey::No_EVP_PKEY_CTX_consumer;
#[cfg(feature = "unstable")]
use crate::pqdsa::signature_context_consumer;
use crate::pqdsa::{parse_pqdsa_public_key, AlgorithmID};
use crate::ptr::LcPtr;
#[cfg(feature = "unstable")]
use crate::signature::MAX_SIGNATURE_CONTEXT_LEN;
use crate::signature::{ParsedPublicKey, ParsedVerificationAlgorithm, VerificationAlgorithm};
use crate::{digest, sealed};
use core::fmt;
use core::fmt::{Debug, Formatter};
#[cfg(feature = "ring-sig-verify")]
use untrusted::Input;

/// A PQDSA verification algorithm.
#[derive(Debug, Eq, PartialEq)]
pub struct PqdsaVerificationAlgorithm {
    pub(crate) id: &'static AlgorithmID,
}

impl sealed::Sealed for PqdsaVerificationAlgorithm {}

/// A PQDSA signing algorithm.
#[derive(Debug, Eq, PartialEq)]
pub struct PqdsaSigningAlgorithm(pub(crate) &'static PqdsaVerificationAlgorithm);

impl PqdsaSigningAlgorithm {
    /// Returns the size of the signature in bytes.
    #[must_use]
    pub fn signature_len(&self) -> usize {
        self.0.id.signature_size_bytes()
    }

    /// Returns the size of the raw public key in bytes.
    #[must_use]
    pub fn public_key_len(&self) -> usize {
        self.0.id.pub_key_size_bytes()
    }

    /// Returns the size of the seed in bytes.
    ///
    /// See [`crate::signature::PqdsaKeyPair::from_seed`].
    #[must_use]
    pub fn seed_len(&self) -> usize {
        self.0.id.seed_size_bytes()
    }
}

/// A PQDSA public key.
#[derive(Clone)]
pub struct PublicKey {
    evp_pkey: LcPtr<EVP_PKEY>,
    pub(crate) octets: Box<[u8]>,
}
unsafe impl Send for PublicKey {}

unsafe impl Sync for PublicKey {}

impl PublicKey {
    pub(crate) fn from_private_evp_pkey(evp_pkey: &LcPtr<EVP_PKEY>) -> Result<Self, Unspecified> {
        let octets = evp_pkey.as_const().marshal_raw_public_key()?;
        Ok(Self {
            evp_pkey: evp_pkey.clone(),
            octets: octets.into_boxed_slice(),
        })
    }
}

impl ParsedVerificationAlgorithm for PqdsaVerificationAlgorithm {
    fn parsed_verify_sig(
        &self,
        public_key: &ParsedPublicKey,
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        let evp_pkey = public_key.key();
        evp_pkey.verify(msg, None, No_EVP_PKEY_CTX_consumer, signature)
    }

    fn parsed_verify_digest_sig(
        &self,
        _public_key: &ParsedPublicKey,
        _digest: &Digest,
        _signature: &[u8],
    ) -> Result<(), Unspecified> {
        // This API cannot be used with ML-DSA, because a `Digest` cannot represent the
        // input that ML-DSA's digest-then-verify flow ("external mu") requires. That flow
        // verifies against the 64-byte message representative
        // mu = SHAKE256(SHAKE256(public_key) || 0x00 || len(ctx) || ctx || message),
        // which is a key-dependent XOF output rather than a fixed-output hash of the
        // message alone. Previously this path verified the digest bytes as if they were
        // a pure ML-DSA message, which is not a construction defined by FIPS 204.
        Err(Unspecified)
    }
}

impl VerificationAlgorithm for PqdsaVerificationAlgorithm {
    /// Verifies the signature of `msg` using the public key `public_key`.
    ///
    /// # Errors
    /// `error::Unspecified` if the signature is invalid.
    #[cfg(feature = "ring-sig-verify")]
    fn verify(
        &self,
        public_key: Input<'_>,
        msg: Input<'_>,
        signature: Input<'_>,
    ) -> Result<(), Unspecified> {
        self.verify_sig(
            public_key.as_slice_less_safe(),
            msg.as_slice_less_safe(),
            signature.as_slice_less_safe(),
        )
    }

    /// Verifies the signature for `msg` using the `public_key`.
    ///
    /// # Errors
    /// `error::Unspecified` if the signature is invalid.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    fn verify_sig(
        &self,
        public_key: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        let evp_pkey = parse_pqdsa_public_key(public_key, self.id)?;

        evp_pkey.verify(msg, None, No_EVP_PKEY_CTX_consumer, signature)
    }

    /// DO NOT USE. This function is required by `VerificationAlgorithm` but cannot be used
    /// with ML-DSA: a `Digest` cannot represent `mu`, the key-dependent "message
    /// representative" that ML-DSA's digest-then-verify flow ("external mu") operates on.
    /// See `parsed_verify_digest_sig` for details.
    ///
    /// # Errors
    /// Always returns `Unspecified`.
    fn verify_digest_sig(
        &self,
        _public_key: &[u8],
        _digest: &digest::Digest,
        _signature: &[u8],
    ) -> Result<(), Unspecified> {
        Err(Unspecified)
    }
}

/// A parsed post-quantum public key, for verification operations that are specific to the
/// post-quantum signature family.
///
/// [`ParsedPublicKey`] is algorithm-erased, so it only exposes operations every signature
/// algorithm supports. Construct a `PqdsaVerifier` from one, or from a
/// [`PqdsaKeyPair`](crate::signature::PqdsaKeyPair), to reach the operations that only
/// post-quantum algorithms have -- currently verification with a domain-separation context
/// string. [`Self::new`] fails for a non-post-quantum key, so the check that the key belongs
/// to this family happens once, at construction, rather than on every operation. An operation
/// can still be unavailable in a particular build: see [`Self::verify_with_context`] regarding
/// the `fips` feature.
///
/// This holds its own counted reference to the key, so it stays usable after the
/// [`ParsedPublicKey`] or key pair it was built from is dropped, and it does not re-parse the
/// key on each verification.
///
/// Every post-quantum signature algorithm currently supported takes a context string, which is
/// why it lives here. Variants specific to one algorithm -- such as ML-DSA's "external mu",
/// whose message representative must be a function of public inputs alone -- belong on
/// ML-DSA-specific types instead.
#[cfg(feature = "unstable")]
#[derive(Clone)]
pub struct PqdsaVerifier {
    evp_pkey: LcPtr<EVP_PKEY>,
    algorithm: &'static PqdsaVerificationAlgorithm,
}

// Holds a counted reference to the same `EVP_PKEY` as the originating `ParsedPublicKey`, and
// only ever uses it through non-mutating operations, which AWS-LC documents as safe to call
// concurrently from multiple threads. See the note on `ParsedPublicKey` in `crate::signature`.
#[cfg(feature = "unstable")]
unsafe impl Send for PqdsaVerifier {}
#[cfg(feature = "unstable")]
unsafe impl Sync for PqdsaVerifier {}

#[cfg(feature = "unstable")]
impl PqdsaVerifier {
    /// Builds a verifier for `public_key`.
    ///
    /// # Errors
    /// Returns `KeyRejected` if `public_key` is not a post-quantum signature public key.
    pub fn new(public_key: &ParsedPublicKey) -> Result<Self, KeyRejected> {
        let algorithm = public_key
            .pqdsa_verification_algorithm()
            .ok_or_else(KeyRejected::wrong_algorithm)?;
        Ok(Self {
            evp_pkey: public_key.key().clone(),
            algorithm,
        })
    }

    /// Builds a verifier from a key already known to be a key for `algorithm`.
    pub(crate) fn from_evp_pkey(
        evp_pkey: LcPtr<EVP_PKEY>,
        algorithm: &'static PqdsaVerificationAlgorithm,
    ) -> Self {
        Self {
            evp_pkey,
            algorithm,
        }
    }

    /// Verifies that `signature` is a valid signature of `msg`, with an empty context string.
    ///
    /// Equivalent to [`ParsedPublicKey::verify_sig`].
    ///
    /// # Errors
    /// `error::Unspecified` if the signature is invalid.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Unspecified> {
        self.verify_context(msg, b"", signature)
    }

    /// Verifies that `signature` is a valid signature of `msg` produced with the
    /// domain-separation context string `context`.
    ///
    /// `context` is an octet string of at most [`MAX_SIGNATURE_CONTEXT_LEN`] bytes. For ML-DSA
    /// it is the `ctx` input to `ML-DSA.Verify` (FIPS 204 section 5.3). An empty context is
    /// equivalent to calling [`Self::verify`].
    ///
    /// Context strings are not supported by the AWS-LC FIPS module that `aws-lc-fips-sys`
    /// currently binds, so under the `fips` feature a non-empty context always fails.
    ///
    /// # Errors
    /// `error::Unspecified` if `context` is longer than [`MAX_SIGNATURE_CONTEXT_LEN`], or if
    /// the signature is invalid.
    //
    // # FIPS
    // Not approved with a non-empty context string.
    pub fn verify_with_context(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        if context.len() > MAX_SIGNATURE_CONTEXT_LEN {
            return Err(Unspecified);
        }
        self.verify_context(msg, context, signature)
    }

    /// Shared implementation. `context` must already have been bounded to
    /// `MAX_SIGNATURE_CONTEXT_LEN`; an empty `context` leaves the operation equivalent to one
    /// with no context configured.
    fn verify_context(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), Unspecified> {
        self.evp_pkey.verify(
            msg,
            None,
            Some(signature_context_consumer(context)),
            signature,
        )
    }

    /// Returns the verification algorithm associated with this verifier.
    #[must_use]
    pub fn algorithm(&self) -> &'static PqdsaVerificationAlgorithm {
        self.algorithm
    }
}

#[cfg(feature = "unstable")]
impl TryFrom<&ParsedPublicKey> for PqdsaVerifier {
    type Error = KeyRejected;

    /// See [`PqdsaVerifier::new`].
    ///
    /// # Errors
    /// Returns `KeyRejected` if `public_key` is not a post-quantum signature public key.
    fn try_from(public_key: &ParsedPublicKey) -> Result<Self, Self::Error> {
        Self::new(public_key)
    }
}

#[cfg(feature = "unstable")]
impl Debug for PqdsaVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqdsaVerifier")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl AsRef<[u8]> for PublicKey {
    /// Serializes the public key as a raw byte string.
    fn as_ref(&self) -> &[u8] {
        self.octets.as_ref()
    }
}

impl AsDer<PublicKeyX509Der<'static>> for PublicKey {
    /// Provides the public key as a DER-encoded (X.509) `SubjectPublicKeyInfo` structure.
    /// # Errors
    /// Returns an error if the public key fails to marshal to X.509.
    fn as_der(&self) -> Result<PublicKeyX509Der<'static>, crate::error::Unspecified> {
        let der = self.evp_pkey.as_const().marshal_rfc5280_public_key()?;
        Ok(PublicKeyX509Der::from(Buffer::new(der)))
    }
}

impl Debug for PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        f.write_str(&format!(
            "PqdsaPublicKey(\"{}\")",
            crate::hex::encode(self.octets.as_ref())
        ))
    }
}
