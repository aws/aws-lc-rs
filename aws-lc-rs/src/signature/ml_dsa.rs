// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! ML-DSA specific support: the "external mu" signing and verification variant.
//!
//! ML-DSA (FIPS 204) signs and verifies the message itself. Internally it first derives a
//! 64-byte *message representative*
//!
//! ```text
//! tr = SHAKE256(public_key, 64)
//! mu = SHAKE256(tr || 0x00 || len(context) || context || message, 64)
//! ```
//!
//! and signs `mu`. The "external mu" variant lets `mu` be derived by a different party, or
//! at a different time, than the one holding the signing key -- useful when the message is
//! large, streamed, or simply not available where the key lives. NIST describes the
//! acceptability of this usage in its [FIPS 204 FAQ].
//!
//! Because `mu` is derived from the public key, an external-mu signature over a message is
//! indistinguishable from, and interchangeable with, an ordinary ML-DSA signature over that
//! same message *and the same context string*. It is not a different signature scheme, only a
//! different way of feeding the message in.
//!
//! This module provides the message representative: [`MuContext`] derives one, and
//! [`ExternalMu`] holds it. Signing and verifying one use the same handles as ordinary
//! ML-DSA signing and verification:
//! [`PqdsaKeyPair::sign_external_mu`](crate::signature::PqdsaKeyPair::sign_external_mu) and
//! [`PqdsaVerifier::verify_external_mu`](crate::signature::PqdsaVerifier::verify_external_mu).
//!
//! # Deriving `mu`
//!
//! [`MuContext`] mirrors [`crate::digest::Context`]: build one from the public key with
//! [`MuContext::new`], feed the message in with [`MuContext::update`] as many times as needed,
//! and call [`MuContext::finish`]. Deriving `mu` needs only the *public* key, so a party that
//! holds neither the signing key nor the signature can do it.
//!
//! The public key is supplied as a [`PqdsaVerifier`], the same handle that verifies the
//! signature. Build one from a [`ParsedPublicKey`](crate::signature::ParsedPublicKey), or, to
//! derive `mu` under a signing key's own public key, directly from a
//! [`PqdsaKeyPair`](crate::signature::PqdsaKeyPair) with `PqdsaVerifier::from`.
//!
//! The default context string is empty. For a protocol that specifies a context, supply it
//! when deriving `mu`, with [`MuContext::new_with_context`] -- not when signing or verifying.
//! Both parties must use the same context.
//!
//! Derivation supports non-empty contexts with either backend. Interoperability with ordinary
//! context-aware signing and verification requires a backend that supports those operations;
//! the bundled FIPS module rejects non-empty contexts on the ordinary path.
//!
//! To derive `mu` for many messages under one key and context, build a `MuContext` once and
//! clone it for each message. The clone carries the already-absorbed public key hash and
//! context, so derivation hashes the public key only once. Signing or verifying a derived
//! `mu` hashes the public key again, to check that the `mu` belongs to that key.
//!
//! # Example
//!
//! ```
//! # use std::error::Error;
//! # fn main() -> Result<(), Box<dyn Error>> {
//! use aws_lc_rs::signature::ml_dsa::MuContext;
//! use aws_lc_rs::signature::{
//!     KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, ML_DSA_44, ML_DSA_44_SIGNING,
//! };
//!
//! let key_pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING)?;
//! let public_key = ParsedPublicKey::new(&ML_DSA_44, key_pair.public_key().as_ref())?;
//! let verifier = PqdsaVerifier::new(&public_key)?;
//!
//! // Some party holding only the public key derives mu, streaming the message.
//! let mut mu_context = MuContext::new(&verifier)?;
//! mu_context.update(b"hello, ")?;
//! mu_context.update(b"world")?;
//! let mu = mu_context.finish()?;
//!
//! // The signing key holder signs mu without ever seeing the message.
//! let mut signature = vec![0u8; key_pair.algorithm().signature_len()];
//! let len = key_pair.sign_external_mu(&mu, &mut signature)?;
//! signature.truncate(len);
//!
//! // The verifier derives mu from the message itself and checks the signature.
//! let mut mu_context = MuContext::new(&verifier)?;
//! mu_context.update(b"hello, world")?;
//! verifier.verify_external_mu(&mu_context.finish()?, &signature)?;
//!
//! // The same signature verifies as an ordinary ML-DSA signature over the message.
//! public_key.verify_sig(b"hello, world", &signature)?;
//! # Ok(())
//! # }
//! ```
//!
//! [FIPS 204 FAQ]:
//!     https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf

use crate::aws_lc::EVP_PKEY;
use crate::error::Unspecified;
use crate::ptr::LcPtr;
use crate::signature::{PqdsaVerificationAlgorithm, PqdsaVerifier, MAX_SIGNATURE_CONTEXT_LEN};
use core::fmt::{Debug, Formatter};
use hasher::{compute_tr, MuHasher, TR_LEN};

mod hasher;

/// The length in bytes of the ML-DSA message representative `mu`.
///
/// FIPS 204 fixes this at `ML_DSA_CRHBYTES` (64) for every ML-DSA parameter set, so it is a
/// property of the scheme rather than of any one algorithm.
pub const MU_LEN: usize = 64;

/// The FIPS 204 "message representative" `mu`, used by the "external mu" variant of ML-DSA.
///
/// Obtain one with [`MuContext`], or, if it was derived elsewhere, with
/// [`Self::import_less_safe`]. Use [`Self::as_ref`] to get the value as a `&[u8]`; it is
/// always [`MU_LEN`] bytes.
///
/// A value produced by this crate remembers which public key it was derived under, so
/// [`PqdsaKeyPair::sign_external_mu`](crate::signature::PqdsaKeyPair::sign_external_mu) and
/// [`PqdsaVerifier::verify_external_mu`](crate::signature::PqdsaVerifier::verify_external_mu)
/// can reject a `mu` belonging to a different key. A value from [`Self::import_less_safe`]
/// cannot carry that binding, and is checked only for algorithm and length.
#[derive(Clone, Copy)]
pub struct ExternalMu {
    /// Keep the FIPS 204 length invariant in the type so every `mu` passed to AWS-LC is
    /// exactly 64 bytes, whether derived locally or imported.
    mu: [u8; MU_LEN],
    algorithm: &'static PqdsaVerificationAlgorithm,
    /// `tr` of the public key this `mu` was derived under, or `None` when it was imported and
    /// therefore has no provenance we can check. See [`Self::import_less_safe`].
    key_binding: Option<[u8; TR_LEN]>,
}

impl ExternalMu {
    /// Imports a `mu` value provided by an external source. This allows for the signing of
    /// content that might not be directly accessible.
    ///
    /// WARNING: unlike a message digest, `mu` binds the message to a *specific public key*.
    /// Signing an imported `mu` is a blind signing operation: the signer cannot check which
    /// message, context, or public key produced it. Verification authenticates the supplied
    /// representative, not those inputs. To authenticate a message, derive `mu` from that
    /// message, the expected context, and the verifier's own public key.
    ///
    /// Ensure the value comes from a trusted source and was derived under `algorithm` and the
    /// key it will be used with. An imported value carries no record of the key it came from,
    /// so signing and verification cannot check that for you, as they can for a value derived
    /// through [`MuContext`]. When possible, prefer deriving `mu` directly.
    ///
    /// # FIPS
    /// An approved signing or verification service indicator does not attest to the source of
    /// an imported `mu`. If FIPS validation is required, the module used to derive `mu` must
    /// have a validated SHAKE256 implementation, and the signing or verifying module must be
    /// validated for the external-mu operation. See NIST's [FIPS 204 FAQ].
    ///
    /// [FIPS 204 FAQ]:
    ///     https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf
    ///
    /// # Errors
    /// Returns `Unspecified` if `algorithm` does not support the external mu variant, or if
    /// `mu` is not exactly [`MU_LEN`] bytes.
    pub fn import_less_safe(
        mu: &[u8],
        algorithm: &'static PqdsaVerificationAlgorithm,
    ) -> Result<Self, Unspecified> {
        if !algorithm.id.is_ml_dsa() {
            return Err(Unspecified);
        }
        Ok(Self {
            mu: mu.try_into()?,
            algorithm,
            key_binding: None,
        })
    }

    /// The ML-DSA algorithm this `mu` was computed for.
    #[must_use]
    pub fn algorithm(&self) -> &'static PqdsaVerificationAlgorithm {
        self.algorithm
    }

    /// Rejects a derived `mu` whose key binding does not match `key`. Without this, a `mu`
    /// derived under a different key of the same parameter set would be signed silently,
    /// producing a signature that is not valid over the message under any key.
    ///
    /// An imported value has no binding to check -- that is the "less safe" part of importing
    /// one. `tr` is a hash of a public key, so a variable-time comparison is fine.
    pub(crate) fn check_key_binding(&self, key: &LcPtr<EVP_PKEY>) -> Result<(), Unspecified> {
        if let Some(bound_tr) = &self.key_binding {
            // Hash the raw encoding, as derivation does, however the key was parsed.
            let raw = key.as_const().marshal_raw_public_key()?;
            if compute_tr(&raw)? != *bound_tr {
                return Err(Unspecified);
            }
        }
        Ok(())
    }
}

impl AsRef<[u8]> for ExternalMu {
    fn as_ref(&self) -> &[u8] {
        &self.mu
    }
}

// Mirrors `Digest`'s Debug: the algorithm followed by the value as hex.
impl Debug for ExternalMu {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        write!(f, "ExternalMu({:?}:", self.algorithm.id)?;
        crate::debug::write_hex_bytes(f, self.as_ref())?;
        write!(f, ")")
    }
}

/// An in-progress derivation of an [`ExternalMu`], bound to a specific ML-DSA public key.
///
/// This mirrors [`crate::digest::Context`]: feed the message in with [`Self::update`] as many
/// times as needed, then call [`Self::finish`]. Because deriving `mu` requires only the
/// public key, a `MuContext` can be built by a party that holds neither the signing key nor
/// the signature -- which is the point of the external mu variant.
///
/// [`Self::new`] uses an empty context string; when the protocol specifies a context, start
/// the derivation with [`Self::new_with_context`].
#[derive(Clone)]
pub struct MuContext {
    algorithm: &'static PqdsaVerificationAlgorithm,
    tr: [u8; TR_LEN],
    hasher: MuHasher,
}

impl MuContext {
    /// Starts deriving `mu` under `public_key` with an empty context string.
    ///
    /// # Errors
    /// Returns `Unspecified` if the key is not ML-DSA or derivation cannot be initialized.
    pub fn new(public_key: &PqdsaVerifier) -> Result<Self, Unspecified> {
        Self::new_with_context(public_key, b"")
    }

    /// Starts deriving `mu` under `public_key` with the domain-separation context string
    /// `context`.
    ///
    /// `context` is an octet string of at most [`MAX_SIGNATURE_CONTEXT_LEN`] bytes. It is the
    /// `ctx` input that ordinary signing and verification would take, as in
    /// [`PqdsaKeyPair::sign_with_context`](crate::signature::PqdsaKeyPair::sign_with_context).
    /// An empty context is equivalent to calling [`Self::new`].
    ///
    /// # Errors
    /// Returns `Unspecified` if the key is not ML-DSA, if `context` is longer than
    /// [`MAX_SIGNATURE_CONTEXT_LEN`] bytes, or if derivation cannot be initialized.
    pub fn new_with_context(
        public_key: &PqdsaVerifier,
        context: &[u8],
    ) -> Result<Self, Unspecified> {
        if context.len() > MAX_SIGNATURE_CONTEXT_LEN {
            return Err(Unspecified);
        }
        let algorithm = public_key.algorithm();
        // Every PQDSA algorithm is currently an ML-DSA parameter set, so this cannot fail yet.
        if !algorithm.id.is_ml_dsa() {
            return Err(Unspecified);
        }
        // Hash the raw encoding, even when the key was parsed from `SubjectPublicKeyInfo`.
        let raw = public_key.key().as_const().marshal_raw_public_key()?;
        let tr = compute_tr(&raw)?;
        Ok(Self {
            algorithm,
            hasher: MuHasher::new(&tr, context)?,
            tr,
        })
    }

    /// Absorbs the next chunk of the message. May be called any number of times, including
    /// zero for an empty message.
    ///
    /// # Errors
    /// Returns `Unspecified` if the computation fails.
    pub fn update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        self.hasher.update(data)
    }

    /// Finishes the derivation and returns `mu`.
    ///
    /// # Errors
    /// Returns `Unspecified` if the computation fails.
    pub fn finish(self) -> Result<ExternalMu, Unspecified> {
        Ok(ExternalMu {
            mu: self.hasher.finish()?,
            algorithm: self.algorithm,
            key_binding: Some(self.tr),
        })
    }

    /// Returns the verification algorithm `mu` is being derived for.
    #[must_use]
    pub fn algorithm(&self) -> &'static PqdsaVerificationAlgorithm {
        self.algorithm
    }
}

impl Debug for MuContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MuContext")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}
