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
use crate::signature::ml_dsa::ExternalMu;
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

    /// The verification algorithm for the same parameter set.
    #[must_use]
    #[inline]
    pub const fn verification_algorithm(&self) -> &'static PqdsaVerificationAlgorithm {
        self.0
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

/// A post-quantum public key, for operations that are specific to the post-quantum signature
/// family -- currently, verification with a context string, and deriving and verifying an
/// ML-DSA "external mu" (see [`crate::signature::ml_dsa`]).
///
/// Build one from a [`ParsedPublicKey`] with [`Self::new`], which fails for a key outside this
/// family, or from a [`PqdsaKeyPair`](crate::signature::PqdsaKeyPair) with `From`. Either way
/// it shares the already-parsed key: it does not re-parse the key for each verification, and
/// it stays usable after the value it was built from is dropped.
///
/// ```
/// # #[cfg(not(feature = "fips"))]
/// # fn main() -> Result<(), aws_lc_rs::error::Unspecified> {
/// use aws_lc_rs::signature::{
///     KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier, ML_DSA_65, ML_DSA_65_SIGNING,
/// };
///
/// const CONTEXT: &[u8] = b"example protocol v1";
///
/// // The signer.
/// let key_pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
/// let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
/// let signature_len = key_pair.sign_with_context(b"message", CONTEXT, &mut signature)?;
/// signature.truncate(signature_len);
///
/// // The verifier, which holds only the public key.
/// let public_key = ParsedPublicKey::new(&ML_DSA_65, key_pair.public_key().as_ref())?;
/// let verifier = PqdsaVerifier::new(&public_key)?;
/// verifier.verify_with_context(b"message", CONTEXT, &signature)?;
///
/// // The context is bound into the signature.
/// assert!(verifier
///     .verify_with_context(b"message", b"another context", &signature)
///     .is_err());
/// assert!(public_key.verify_sig(b"message", &signature).is_err());
/// # Ok(())
/// # }
/// # // The bundled FIPS module does not support non-empty contexts.
/// # #[cfg(feature = "fips")]
/// # fn main() {}
/// ```
#[cfg(feature = "unstable")]
#[derive(Clone)]
pub struct PqdsaVerifier {
    evp_pkey: LcPtr<EVP_PKEY>,
    algorithm: &'static PqdsaVerificationAlgorithm,
}

// The `EVP_PKEY` is only used through non-mutating operations, which AWS-LC documents as safe
// to call concurrently. See the note on `ParsedPublicKey` in `crate::signature`.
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

    pub(crate) fn key(&self) -> &LcPtr<EVP_PKEY> {
        &self.evp_pkey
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
    /// With the `fips` feature, support depends on the selected AWS-LC FIPS module. The module
    /// bundled with `aws-lc-fips-sys` rejects non-empty contexts; a system-provided module may
    /// support them. To find out before making a call, check
    /// [`fips_version`](crate::fips_version): module version 4 rejects non-empty contexts, and
    /// version 5 and later support them.
    ///
    /// # Errors
    /// `error::Unspecified` if `context` is longer than [`MAX_SIGNATURE_CONTEXT_LEN`], if the
    /// linked AWS-LC library does not support a non-empty `context`, or if the signature is
    /// invalid.
    ///
    /// An over-long or unsupported context is reported the same way as an invalid signature, so
    /// an error does not by itself mean that the signature is invalid.
    //
    // # FIPS
    // Non-empty contexts are not approved by the bundled FIPS module, which rejects them.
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

    /// Verifies that `signature` is a valid signature of the ML-DSA message representative
    /// `mu` ("external mu").
    ///
    /// This authenticates the supplied `mu`, not the message or context claimed to have
    /// produced it. To verify a message, derive `mu` from it and the expected context with a
    /// [`MuContext`](crate::signature::ml_dsa::MuContext) built from this verifier. A `mu`
    /// derived that way is checked against this key; an
    /// [imported value](ExternalMu::import_less_safe) has no key binding to check. See
    /// [`crate::signature::ml_dsa`].
    ///
    /// # Errors
    /// `error::Unspecified` if `mu` was derived for a different algorithm or under a different
    /// key, or if the signature is invalid.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    pub fn verify_external_mu(&self, mu: &ExternalMu, signature: &[u8]) -> Result<(), Unspecified> {
        if mu.algorithm() != self.algorithm {
            return Err(Unspecified);
        }
        self.evp_pkey
            .verify_digest_sig(mu.into(), No_EVP_PKEY_CTX_consumer, signature)
    }

    /// Shared implementation of [`Self::verify`] and [`Self::verify_with_context`].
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
