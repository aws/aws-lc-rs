// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use crate::aws_lc::{
    EVP_PKEY_CTX_pqdsa_set_params, EVP_PKEY_pqdsa_new_raw_private_key, EVP_PKEY, EVP_PKEY_PQDSA,
};
use crate::encoding::{AsDer, AsRawBytes, Pkcs8V1Der, PqdsaPrivateKeyRaw, PqdsaSeedRaw};
use crate::error::{KeyRejected, Unspecified};
#[cfg(feature = "unstable")]
use crate::evp_pkey::No_EVP_PKEY_CTX_consumer;
use crate::pkcs8;
use crate::pkcs8::{Document, Version};
#[cfg(feature = "unstable")]
use crate::pqdsa::signature::PqdsaVerifier;
use crate::pqdsa::signature::{PqdsaSigningAlgorithm, PublicKey};
use crate::pqdsa::{signature_context_consumer, validate_pqdsa_evp_key};
use crate::ptr::LcPtr;
#[cfg(feature = "unstable")]
use crate::signature::ml_dsa::ExternalMu;
use crate::signature::KeyPair;
#[cfg(feature = "unstable")]
use crate::signature::MAX_SIGNATURE_CONTEXT_LEN;
use core::ffi::c_int;
use core::fmt::{Debug, Formatter};

/// A PQDSA (Post-Quantum Digital Signature Algorithm) key pair, used for signing and verification.
#[derive(Clone)]
#[allow(clippy::module_name_repetitions)]
pub struct PqdsaKeyPair {
    algorithm: &'static PqdsaSigningAlgorithm,
    evp_pkey: LcPtr<EVP_PKEY>,
    pubkey: PublicKey,
}

#[allow(clippy::missing_fields_in_debug)]
impl Debug for PqdsaKeyPair {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqdsaKeyPair")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl KeyPair for PqdsaKeyPair {
    type PublicKey = PublicKey;

    fn public_key(&self) -> &Self::PublicKey {
        &self.pubkey
    }
}

/// A PQDSA private key.
pub struct PqdsaPrivateKey<'a>(pub(crate) &'a PqdsaKeyPair);

impl Debug for PqdsaPrivateKey<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str(&format!("PqdsaPrivateKey({:?})", self.0.algorithm.0.id))
    }
}

impl AsDer<Pkcs8V1Der<'static>> for PqdsaPrivateKey<'_> {
    /// Serializes the key to PKCS#8 v1 DER.
    ///
    /// See [`PqdsaKeyPair::to_pkcs8v1`] for the chosen representation of the private key.
    ///
    /// # Errors
    /// Returns `Unspecified` if serialization fails.
    fn as_der(&self) -> Result<Pkcs8V1Der<'static>, Unspecified> {
        Ok(Pkcs8V1Der::new(
            self.0
                .evp_pkey
                .as_const()
                .marshal_rfc5208_private_key(pkcs8::Version::V1)?,
        ))
    }
}

impl AsRawBytes<PqdsaPrivateKeyRaw<'static>> for PqdsaPrivateKey<'_> {
    /// Serializes the expanded raw private key.
    ///
    /// This can be passed back to [`PqdsaKeyPair::from_raw_private_key`].
    fn as_raw_bytes(&self) -> Result<PqdsaPrivateKeyRaw<'static>, Unspecified> {
        Ok(PqdsaPrivateKeyRaw::new(
            self.0.evp_pkey.as_const().marshal_raw_private_key()?,
        ))
    }
}

impl PqdsaKeyPair {
    /// Generates a new PQDSA key pair for the specified algorithm.
    ///
    /// # Errors
    /// Returns `Unspecified` if the key generation fails.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    pub fn generate(algorithm: &'static PqdsaSigningAlgorithm) -> Result<Self, Unspecified> {
        let evp_pkey = evp_key_pqdsa_generate(algorithm.0.id.nid())?;
        let pubkey = PublicKey::from_private_evp_pkey(&evp_pkey)?;
        Ok(Self {
            algorithm,
            evp_pkey,
            pubkey,
        })
    }

    /// Constructs a key pair from the parsing of PKCS#8.
    ///
    /// This accepts either the seed or expanded private key encodings. If both are present in the
    /// input, they are validated to agree with each other.
    ///
    /// # Errors
    /// Returns `Unspecified` if the key is not valid for the specified signing algorithm.
    pub fn from_pkcs8(
        algorithm: &'static PqdsaSigningAlgorithm,
        pkcs8: &[u8],
    ) -> Result<Self, KeyRejected> {
        let evp_pkey = LcPtr::<EVP_PKEY>::parse_rfc5208_private_key(pkcs8, EVP_PKEY_PQDSA)?;
        validate_pqdsa_evp_key(&evp_pkey, algorithm.0.id)?;
        let pubkey = PublicKey::from_private_evp_pkey(&evp_pkey)?;
        Ok(Self {
            algorithm,
            evp_pkey,
            pubkey,
        })
    }

    /// Constructs a key pair from raw private key bytes.
    ///
    /// This expects the expanded form of the raw private key bytes.
    ///
    /// # Errors
    /// Returns `Unspecified` if the key is not valid for the specified signing algorithm.
    pub fn from_raw_private_key(
        algorithm: &'static PqdsaSigningAlgorithm,
        raw_private_key: &[u8],
    ) -> Result<Self, KeyRejected> {
        let evp_pkey = LcPtr::<EVP_PKEY>::parse_raw_private_key(raw_private_key, EVP_PKEY_PQDSA)?;
        validate_pqdsa_evp_key(&evp_pkey, algorithm.0.id)?;
        let pubkey = PublicKey::from_private_evp_pkey(&evp_pkey)?;
        Ok(Self {
            algorithm,
            evp_pkey,
            pubkey,
        })
    }

    /// Constructs a key pair deterministically from a 32-byte seed.
    ///
    /// Per FIPS 204, the same seed always produces the same key pair. This enables
    /// reproducible key generation for testing, ACVP validation, and interoperability
    /// with implementations that store seeds rather than expanded private keys.
    ///
    /// `algorithm` is the [`PqdsaSigningAlgorithm`] to be associated with the key pair.
    ///
    /// `seed` is the 32-byte seed from which the key pair is deterministically derived.
    /// All ML-DSA variants (ML-DSA-44, ML-DSA-65, ML-DSA-87) use 32-byte seeds.
    ///
    /// # Security Considerations
    ///
    /// The seed is the root secret. Compromise of the seed is equivalent to compromise
    /// of the private key. Callers are responsible for generating seeds from a
    /// cryptographically secure random source and protecting them accordingly.
    ///
    /// The seed should be produced from random entropy such as through [`crate::rand::fill`].
    /// However, for users requiring FIPS, the seed must be produced from
    /// [`Self::generate`]. The [`Self::seed`] method returns the seed of a key pair, and the
    /// [`Self::to_pkcs8v1`] method serializes the private key in seed form.
    /// AWS-LC keeps the seed in the internal representation when possible, but if [`PqdsaKeyPair`]
    /// is constructed from the expanded form (via [`Self::from_raw_private_key`]) the seed cannot
    /// be obtained and both [`Self::seed`] and [`Self::to_pkcs8v1`] will fail.
    ///
    /// This method expands the seed into the full private key internally. The expanded private key
    /// can be retrieved via [`Self::private_key`] and serialized via
    /// [`PqdsaPrivateKey::as_raw_bytes`].
    ///
    /// # Errors
    ///
    /// Returns `KeyRejected::too_small()` if `seed.len() < 32`.
    ///
    /// Returns `KeyRejected::too_large()` if `seed.len() > 32`.
    ///
    /// Returns `KeyRejected::unspecified()` if the underlying cryptographic operation fails.
    pub fn from_seed(
        algorithm: &'static PqdsaSigningAlgorithm,
        seed: &[u8],
    ) -> Result<Self, KeyRejected> {
        let expected_seed_len = algorithm.0.id.seed_size_bytes();
        match seed.len().cmp(&expected_seed_len) {
            core::cmp::Ordering::Less => return Err(KeyRejected::too_small()),
            core::cmp::Ordering::Greater => return Err(KeyRejected::too_large()),
            core::cmp::Ordering::Equal => {}
        }
        let nid = algorithm.0.id.nid();
        let evp_pkey = LcPtr::new(unsafe {
            EVP_PKEY_pqdsa_new_raw_private_key(nid, seed.as_ptr(), seed.len())
        })
        .map_err(|()| KeyRejected::unspecified())?;
        validate_pqdsa_evp_key(&evp_pkey, algorithm.0.id)?;
        let pubkey =
            PublicKey::from_private_evp_pkey(&evp_pkey).map_err(|_| KeyRejected::unspecified())?;
        Ok(Self {
            algorithm,
            evp_pkey,
            pubkey,
        })
    }

    /// Serializes the private key to PKCS#8 v1 DER.
    ///
    /// This currently serializes the seed. If the seed is not available (for example when this
    /// [`PqdsaKeyPair`] was constructed from the expanded private key via
    /// [`Self::from_raw_private_key`]), serialization fails and this currently returns an error. A
    /// future implementation may encode the expanded form of the key instead. The seed itself is
    /// returned by [`Self::seed`].
    ///
    /// # Errors
    /// Returns `Unspecified` if serialization fails.
    pub fn to_pkcs8v1(&self) -> Result<Document, Unspecified> {
        Ok(Document::new(
            self.evp_pkey
                .as_const()
                .marshal_rfc5208_private_key(Version::V1)?,
        ))
    }

    /// Returns the seed that this key pair is derived from.
    ///
    /// The raw seed is the most compact representation of the private key, but it does not
    /// identify the signing algorithm. To reconstruct this key pair, pass the same signing
    /// algorithm and this seed to [`Self::from_seed`]. [`Self::to_pkcs8v1`] encodes both
    /// the algorithm and the seed. Compromise of the seed is equivalent to compromise of the
    /// private key.
    ///
    /// # Errors
    /// Returns `Unspecified` if the seed is not available, for example when this
    /// [`PqdsaKeyPair`] was constructed from the expanded private key via
    /// [`Self::from_raw_private_key`].
    pub fn seed(&self) -> Result<PqdsaSeedRaw<'static>, Unspecified> {
        let seed_len = self.algorithm.0.id.seed_size_bytes();
        let mut seed = vec![0u8; seed_len];
        let result = self
            .evp_pkey
            .as_const()
            .marshal_private_seed_to_buffer(&mut seed);
        // Wrap first, so that the buffer is zeroized on failure too.
        let seed = PqdsaSeedRaw::new(seed);
        if result == Ok(seed_len) {
            Ok(seed)
        } else {
            Err(Unspecified)
        }
    }

    /// Deprecated alias for [`Self::to_pkcs8v1`].
    ///
    /// This method predates the stabilization of the ML-DSA API and is retained for
    /// consumers of the `unstable` feature; it will be removed in a future release.
    ///
    /// # Errors
    /// Returns `Unspecified` if serialization fails.
    #[cfg(feature = "unstable")]
    #[deprecated(since = "1.18.0", note = "use `PqdsaKeyPair::to_pkcs8v1`")]
    pub fn to_pkcs8(&self) -> Result<Document, Unspecified> {
        self.to_pkcs8v1()
    }

    /// Uses this key to sign the message provided. The signature is written to the `signature`
    /// slice provided, which must be at least [`PqdsaSigningAlgorithm::signature_len`] bytes
    /// long. It returns the length of the signature on success.
    ///
    /// This signs with an empty context string. See `Self::sign_with_context`, available with
    /// the `unstable` feature, to supply one.
    ///
    /// # Errors
    /// Returns `Unspecified` if `signature` is too small or if signing fails.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    pub fn sign(&self, msg: &[u8], signature: &mut [u8]) -> Result<usize, Unspecified> {
        self.sign_context(msg, b"", signature)
    }

    /// Uses this key to sign the message provided, with a domain-separation context string.
    ///
    /// `context` is an octet string of at most
    /// [`MAX_SIGNATURE_CONTEXT_LEN`](crate::signature::MAX_SIGNATURE_CONTEXT_LEN) bytes. For
    /// ML-DSA it is the `ctx` input to `ML-DSA.Sign` (FIPS 204 section 5.2). An empty context
    /// is equivalent to calling [`Self::sign`].
    ///
    /// Verify the signature with
    /// [`PqdsaVerifier::verify_with_context`](crate::signature::PqdsaVerifier::verify_with_context),
    /// using the same context.
    ///
    /// With the `fips` feature, support depends on the selected AWS-LC FIPS module. The module
    /// bundled with `aws-lc-fips-sys` rejects non-empty contexts; a system-provided module may
    /// support them. To find out before making a call, check
    /// [`fips_version`](crate::fips_version): module version 4 rejects non-empty contexts, and
    /// version 5 and later support them.
    ///
    /// ```
    /// # #[cfg(not(feature = "fips"))]
    /// # fn main() -> Result<(), aws_lc_rs::error::Unspecified> {
    /// use aws_lc_rs::signature::{PqdsaKeyPair, PqdsaVerifier, ML_DSA_65_SIGNING};
    ///
    /// const CONTEXT: &[u8] = b"example protocol v1";
    ///
    /// let key_pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    /// let mut signature = vec![0; key_pair.algorithm().signature_len()];
    /// let signature_len = key_pair.sign_with_context(b"message", CONTEXT, &mut signature)?;
    /// signature.truncate(signature_len);
    ///
    /// let verifier = PqdsaVerifier::from(&key_pair);
    /// verifier.verify_with_context(b"message", CONTEXT, &signature)?;
    /// # Ok(())
    /// # }
    /// # // The bundled FIPS module does not support non-empty contexts.
    /// # #[cfg(feature = "fips")]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    /// Returns `Unspecified` if `context` is longer than
    /// [`MAX_SIGNATURE_CONTEXT_LEN`](crate::signature::MAX_SIGNATURE_CONTEXT_LEN), if the
    /// linked AWS-LC library does not support a non-empty `context`, if `signature` is too
    /// small, or if signing fails.
    //
    // # FIPS
    // Non-empty contexts are not approved by the bundled FIPS module, which rejects them.
    #[cfg(feature = "unstable")]
    pub fn sign_with_context(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        if context.len() > MAX_SIGNATURE_CONTEXT_LEN {
            return Err(Unspecified);
        }
        self.sign_context(msg, context, signature)
    }

    /// Signs a separately derived ML-DSA message representative `mu` ("external mu"), without
    /// the message or context. The signature is written to the `signature` slice provided,
    /// which must be at least [`PqdsaSigningAlgorithm::signature_len`] bytes long. It returns
    /// the length of the signature on success.
    ///
    /// For a `mu` correctly derived under this key, the result is an ordinary ML-DSA signature
    /// over that message and context. A `mu` derived with
    /// [`MuContext`](crate::signature::ml_dsa::MuContext) is checked against this key; for an
    /// [imported value](ExternalMu::import_less_safe), the caller must establish its
    /// provenance. See [`crate::signature::ml_dsa`].
    ///
    /// To sign a message that is streamed, or too large to hold in memory, derive `mu` under
    /// this key pair's own public key:
    ///
    /// ```
    /// # fn main() -> Result<(), aws_lc_rs::error::Unspecified> {
    /// use aws_lc_rs::signature::ml_dsa::MuContext;
    /// use aws_lc_rs::signature::{PqdsaKeyPair, PqdsaVerifier, ML_DSA_65_SIGNING};
    ///
    /// let key_pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?;
    /// let verifier = PqdsaVerifier::from(&key_pair);
    ///
    /// let mut mu_context = MuContext::new(&verifier)?;
    /// for chunk in [&b"a streamed "[..], b"message"] {
    ///     mu_context.update(chunk)?;
    /// }
    /// let mu = mu_context.finish()?;
    ///
    /// let mut signature = vec![0; key_pair.algorithm().signature_len()];
    /// let signature_len = key_pair.sign_external_mu(&mu, &mut signature)?;
    /// signature.truncate(signature_len);
    ///
    /// // The result is an ordinary ML-DSA signature over the whole message.
    /// verifier.verify(b"a streamed message", &signature)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns `Unspecified` if `mu` was derived for a different algorithm or under a different
    /// key, if `signature` is too small, or if signing fails.
    //
    // # FIPS
    // Approved for all supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87.
    #[cfg(feature = "unstable")]
    pub fn sign_external_mu(
        &self,
        mu: &ExternalMu,
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        if mu.algorithm() != self.algorithm.verification_algorithm() {
            return Err(Unspecified);
        }
        self.sign_into(signature, |evp_pkey| {
            evp_pkey.sign_digest(mu.into(), No_EVP_PKEY_CTX_consumer)
        })
    }

    /// Shared implementation of [`Self::sign`] and [`Self::sign_with_context`].
    fn sign_context(
        &self,
        msg: &[u8],
        context: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Unspecified> {
        self.sign_into(signature, |evp_pkey| {
            evp_pkey.sign(msg, None, Some(signature_context_consumer(context)))
        })
    }

    /// Checks that `signature` can hold a signature, produces one with `sign`, and copies it
    /// into `signature`.
    fn sign_into(
        &self,
        signature: &mut [u8],
        sign: impl FnOnce(&LcPtr<EVP_PKEY>) -> Result<Box<[u8]>, Unspecified>,
    ) -> Result<usize, Unspecified> {
        let sig_length = self.algorithm.signature_len();
        if signature.len() < sig_length {
            return Err(Unspecified);
        }
        let sig_bytes = sign(&self.evp_pkey)?;
        // Signatures have a fixed length for every supported algorithm. Return an error,
        // rather than let `copy_from_slice` panic, if that ever fails to hold.
        if sig_bytes.len() != sig_length {
            return Err(Unspecified);
        }
        signature[0..sig_length].copy_from_slice(&sig_bytes);
        Ok(sig_length)
    }

    /// Returns the signing algorithm associated with this key pair.
    #[must_use]
    pub fn algorithm(&self) -> &'static PqdsaSigningAlgorithm {
        self.algorithm
    }

    /// Returns the private key associated with this key pair.
    #[must_use]
    pub fn private_key(&self) -> PqdsaPrivateKey<'_> {
        PqdsaPrivateKey(self)
    }
}

unsafe impl Send for PqdsaKeyPair {}

unsafe impl Sync for PqdsaKeyPair {}

#[cfg(feature = "unstable")]
impl From<&PqdsaKeyPair> for PqdsaVerifier {
    /// Builds a verifier for the public key of `key_pair`, without encoding and re-parsing it.
    ///
    /// The verifier shares the key pair's underlying key, so the private key is not freed
    /// until both the key pair and the verifier have been dropped.
    fn from(key_pair: &PqdsaKeyPair) -> Self {
        PqdsaVerifier::from_evp_pkey(
            key_pair.evp_pkey.clone(),
            key_pair.algorithm.verification_algorithm(),
        )
    }
}

pub(crate) fn evp_key_pqdsa_generate(nid: c_int) -> Result<LcPtr<EVP_PKEY>, Unspecified> {
    let params_fn = |ctx| {
        if 1 == unsafe { EVP_PKEY_CTX_pqdsa_set_params(ctx, nid) } {
            Ok(())
        } else {
            Err(())
        }
    };
    LcPtr::<EVP_PKEY>::generate(EVP_PKEY_PQDSA, Some(params_fn))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::signature::{
        UnparsedPublicKey, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
    };

    const TEST_ALGORITHMS: &[&PqdsaSigningAlgorithm] =
        &[&ML_DSA_44_SIGNING, &ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING];

    #[test]
    fn test_public_key_serialization() {
        for &alg in TEST_ALGORITHMS {
            // Generate a new key pair
            let keypair = PqdsaKeyPair::generate(alg).unwrap();
            let message = b"Test message";
            let different_message = b"Different message";
            let mut signature = vec![0; alg.signature_len()];
            assert!(keypair
                .sign(message, &mut signature[0..(alg.signature_len() - 1)])
                .is_err());
            let sig_len = keypair.sign(message, &mut signature).unwrap();
            assert_eq!(sig_len, alg.signature_len());
            let invalid_signature = vec![0u8; alg.signature_len()];

            let original_public_key = keypair.public_key();

            let x509_der = original_public_key.as_der().unwrap();
            let x509_public_key = UnparsedPublicKey::new(alg.0, x509_der.as_ref());
            assert!(x509_public_key.verify(message, signature.as_ref()).is_ok());
            assert!(x509_public_key
                .verify(different_message, signature.as_ref())
                .is_err());
            assert!(x509_public_key.verify(message, &invalid_signature).is_err());

            let raw = original_public_key.as_ref();
            let raw_public_key = UnparsedPublicKey::new(alg.0, raw);
            assert!(raw_public_key.verify(message, signature.as_ref()).is_ok());
            assert!(raw_public_key
                .verify(different_message, signature.as_ref())
                .is_err());
            assert!(raw_public_key
                .verify(different_message, &invalid_signature)
                .is_err());

            #[cfg(feature = "ring-sig-verify")]
            #[allow(deprecated)]
            {
                use crate::signature::VerificationAlgorithm;
                assert!(alg
                    .0
                    .verify(
                        raw.into(),
                        message.as_ref().into(),
                        signature.as_slice().into()
                    )
                    .is_ok());
            }
        }
    }

    #[test]
    fn test_private_key_serialization() {
        for &alg in TEST_ALGORITHMS {
            // Generate a new key pair
            let keypair = PqdsaKeyPair::generate(alg).unwrap();
            let message = b"Test message";
            let mut original_signature = vec![0; alg.signature_len()];
            let sig_len = keypair.sign(message, &mut original_signature).unwrap();
            assert_eq!(sig_len, alg.signature_len());

            let public_key = keypair.public_key();
            let unparsed_public_key = UnparsedPublicKey::new(alg.0, public_key.as_ref());
            unparsed_public_key
                .verify(message, original_signature.as_ref())
                .unwrap();

            let pkcs8_1 = keypair.to_pkcs8v1().unwrap();
            let pkcs8_2 = keypair.private_key().as_der().unwrap();
            let raw = keypair.private_key().as_raw_bytes().unwrap();

            assert_eq!(pkcs8_1.as_ref(), pkcs8_2.as_ref());

            let pkcs8_keypair = PqdsaKeyPair::from_pkcs8(alg, pkcs8_1.as_ref()).unwrap();
            let raw_keypair = PqdsaKeyPair::from_raw_private_key(alg, raw.as_ref()).unwrap();

            assert_eq!(pkcs8_keypair.evp_pkey, raw_keypair.evp_pkey);
        }
    }

    #[test]
    fn test_from_seed() {
        for &alg in TEST_ALGORITHMS {
            let seed = [1u8; 32];
            let kp = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            assert_eq!(kp.algorithm(), alg);
            // Verify key works for signing
            let msg = b"seed test";
            let mut sig = vec![0u8; alg.signature_len()];
            let sig_len = kp.sign(msg, &mut sig).unwrap();
            assert_eq!(sig_len, alg.signature_len());
            let public_key = UnparsedPublicKey::new(alg.0, kp.public_key().as_ref());
            public_key.verify(msg, &sig).unwrap();
        }
    }

    #[test]
    fn test_from_seed_deterministic() {
        for &alg in TEST_ALGORITHMS {
            let seed = [42u8; 32];
            let kp1 = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            let kp2 = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            assert_eq!(kp1.public_key().as_ref(), kp2.public_key().as_ref());
        }
    }

    #[test]
    fn test_from_seed_wrong_size() {
        use crate::error::KeyRejected;
        for &alg in TEST_ALGORITHMS {
            assert_eq!(
                PqdsaKeyPair::from_seed(alg, &[0u8; 31]).err(),
                Some(KeyRejected::too_small())
            );
            assert_eq!(
                PqdsaKeyPair::from_seed(alg, &[0u8; 33]).err(),
                Some(KeyRejected::too_large())
            );
            assert_eq!(
                PqdsaKeyPair::from_seed(alg, &[]).err(),
                Some(KeyRejected::too_small())
            );
        }
    }

    #[test]
    fn test_from_seed_different_seeds_different_keys() {
        for &alg in TEST_ALGORITHMS {
            let kp1 = PqdsaKeyPair::from_seed(alg, &[1u8; 32]).unwrap();
            let kp2 = PqdsaKeyPair::from_seed(alg, &[2u8; 32]).unwrap();
            assert_ne!(kp1.public_key().as_ref(), kp2.public_key().as_ref());
        }
    }

    #[test]
    fn test_from_seed_raw_private_key_roundtrip() {
        use crate::encoding::AsRawBytes;
        for &alg in TEST_ALGORITHMS {
            let seed = [55u8; 32];
            let kp = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            let raw_bytes = kp.private_key().as_raw_bytes().unwrap();
            let kp2 = PqdsaKeyPair::from_raw_private_key(alg, raw_bytes.as_ref()).unwrap();
            assert_eq!(kp.public_key().as_ref(), kp2.public_key().as_ref());
        }
    }

    #[test]
    fn test_from_seed_pkcs8_roundtrip() {
        for &alg in TEST_ALGORITHMS {
            let seed = [77u8; 32];
            let kp = PqdsaKeyPair::from_seed(alg, &seed).unwrap();
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            let kp2 = PqdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
            assert_eq!(kp.public_key().as_ref(), kp2.public_key().as_ref());
        }
    }

    #[test]
    fn test_from_seed_same_seed_different_algorithms() {
        // Same seed with different algorithms should produce different keys
        let seed = [42u8; 32];
        let kp_44 = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).unwrap();
        let kp_65 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        let kp_87 = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed).unwrap();
        // Public keys have different sizes across algorithms, so they must differ
        assert_ne!(
            kp_44.public_key().as_ref().len(),
            kp_65.public_key().as_ref().len()
        );
        assert_ne!(
            kp_65.public_key().as_ref().len(),
            kp_87.public_key().as_ref().len()
        );
    }

    // `from_raw_private_key` documents that it expects the *expanded* form of the
    // raw private key bytes, not the 32-byte seed. Feeding it a seed-sized input
    // must be rejected rather than silently misinterpreted.
    #[test]
    fn test_from_raw_private_key_rejects_seed() {
        for &alg in TEST_ALGORITHMS {
            // A 32-byte seed is far smaller than any expanded private key, so it
            // must not be accepted as an expanded key.
            assert!(PqdsaKeyPair::from_raw_private_key(alg, &[7u8; 32]).is_err());
        }
    }

    // `to_pkcs8v1` documents that it prefers serializing just the seed. When a key
    // pair is created from a seed, the PKCS#8 output must therefore be the compact
    // seed encoding, which is dramatically smaller than the expanded private key.
    #[test]
    fn test_from_seed_pkcs8_is_seed_form() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::from_seed(alg, &[3u8; 32]).unwrap();
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            let raw_expanded = kp.private_key().as_raw_bytes().unwrap();
            // The seed-form PKCS#8 wraps only the 32-byte seed (plus ASN.1
            // framing), so it is far smaller than the expanded private key.
            assert!(
                pkcs8.as_ref().len() < raw_expanded.as_ref().len(),
                "seed-form pkcs8 ({}) should be smaller than expanded key ({})",
                pkcs8.as_ref().len(),
                raw_expanded.as_ref().len(),
            );
            assert!(
                pkcs8.as_ref().len() < 128,
                "seed-form pkcs8 should be compact, got {}",
                pkcs8.as_ref().len(),
            );
        }
    }

    // `from_seed` documents that if a `PqdsaKeyPair` is constructed from the
    // expanded form the seed cannot be obtained. AWS-LC's PKCS#8 encoding only
    // emits the seed, so a key pair with no seed available cannot be serialized to
    // PKCS#8 at all -- `to_pkcs8v1` returns an error rather than falling back to the
    // expanded encoding.
    #[test]
    fn test_expanded_key_pkcs8_unavailable() {
        for &alg in TEST_ALGORITHMS {
            // Round-trip through the raw (expanded) encoding to drop the seed.
            let seed_kp = PqdsaKeyPair::from_seed(alg, &[4u8; 32]).unwrap();
            let raw = seed_kp.private_key().as_raw_bytes().unwrap();
            let expanded_kp = PqdsaKeyPair::from_raw_private_key(alg, raw.as_ref()).unwrap();

            // The expanded-form key pair still signs and exposes the expanded raw
            // bytes...
            assert!(expanded_kp.private_key().as_raw_bytes().is_ok());
            // ...but the seed is gone, so PKCS#8 serialization is unavailable.
            assert!(
                expanded_kp.to_pkcs8v1().is_err(),
                "expanded-only key unexpectedly serialized to PKCS#8",
            );
        }
    }

    // `from_pkcs8` documents that it accepts the seed encoding, and `to_pkcs8v1`
    // documents that it prefers the seed. A seed -> PKCS#8 -> key pair -> PKCS#8
    // round-trip must therefore preserve the seed form byte-for-byte.
    #[test]
    fn test_from_seed_pkcs8_roundtrip_preserves_seed_form() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::from_seed(alg, &[8u8; 32]).unwrap();
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            let reparsed = PqdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
            let pkcs8_again = reparsed.to_pkcs8v1().unwrap();
            // Seed is retained through parsing, so re-serialization is identical.
            assert_eq!(pkcs8.as_ref(), pkcs8_again.as_ref());
            // And the reconstructed key pair is the same key.
            assert_eq!(kp.public_key().as_ref(), reparsed.public_key().as_ref());
        }
    }

    // `PqdsaPrivateKey::as_der` documents that it uses the representation chosen by
    // `to_pkcs8v1`. For a seed-derived key that representation is the seed form, so
    // `as_der` and `to_pkcs8v1` must agree.
    #[test]
    fn test_from_seed_as_der_matches_to_pkcs8v1() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::from_seed(alg, &[11u8; 32]).unwrap();
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            let der = kp.private_key().as_der().unwrap();
            assert_eq!(pkcs8.as_ref(), der.as_ref());
        }
    }

    // Additional test for the algorithm getter
    #[test]
    fn test_algorithm_getter() {
        for &alg in TEST_ALGORITHMS {
            let keypair = PqdsaKeyPair::generate(alg).unwrap();
            assert_eq!(keypair.algorithm(), alg);
        }
    }

    #[test]
    fn test_algorithm_lengths() {
        for (alg, signature_len, public_key_len) in [
            (&ML_DSA_44_SIGNING, 2420, 1312),
            (&ML_DSA_65_SIGNING, 3309, 1952),
            (&ML_DSA_87_SIGNING, 4627, 2592),
        ] {
            assert_eq!(alg.signature_len(), signature_len);
            assert_eq!(alg.public_key_len(), public_key_len);
            assert_eq!(alg.seed_len(), 32);
        }
    }

    // The deprecated `to_pkcs8` alias is retained for consumers of the `unstable`
    // feature; it must produce the same encoding as `to_pkcs8v1`.
    #[cfg(feature = "unstable")]
    #[allow(deprecated)]
    #[test]
    fn test_to_pkcs8_deprecated_alias() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::from_seed(alg, &[9u8; 32]).unwrap();
            assert_eq!(
                kp.to_pkcs8().unwrap().as_ref(),
                kp.to_pkcs8v1().unwrap().as_ref()
            );
        }
    }

    // DER-encodes an element with the single-byte identifier `tag`.
    fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut element = vec![tag];
        if let Ok(len) = u8::try_from(contents.len()) {
            if len >= 0x80 {
                element.push(0x81);
            }
            element.push(len);
        } else {
            element.push(0x82);
            element.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
        }
        element.extend_from_slice(contents);
        element
    }

    // Returns the PKCS#8 v1 encoding of `kp` with the contents of its `privateKey` replaced.
    fn pkcs8v1_with_private_key(kp: &PqdsaKeyPair, private_key: &[u8]) -> Vec<u8> {
        let pkcs8 = kp.to_pkcs8v1().unwrap();
        // The version and the AlgorithmIdentifier are the 16 bytes after the outer header.
        let version_and_algorithm = &pkcs8.as_ref()[2..18];
        der(
            0x30,
            &[version_and_algorithm, &der(0x04, private_key)].concat(),
        )
    }

    #[test]
    fn test_seed_roundtrip() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::generate(alg).unwrap();
            let seed = kp.seed().unwrap();
            assert_eq!(seed.as_ref().len(), alg.seed_len());

            let from_seed = PqdsaKeyPair::from_seed(alg, seed.as_ref()).unwrap();
            assert_eq!(kp.public_key().as_ref(), from_seed.public_key().as_ref());
            assert_eq!(from_seed.seed().unwrap().as_ref(), seed.as_ref());

            let pkcs8 = kp.to_pkcs8v1().unwrap();
            let from_pkcs8 = PqdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
            assert_eq!(from_pkcs8.seed().unwrap().as_ref(), seed.as_ref());
        }
    }

    #[test]
    fn test_seed_matches_pkcs8v1() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::generate(alg).unwrap();
            let seed = kp.seed().unwrap();
            let pkcs8 = kp.to_pkcs8v1().unwrap();
            assert!(pkcs8.as_ref().ends_with(&der(0x80, seed.as_ref())));
        }
    }

    #[test]
    fn test_seed_unavailable_for_expanded_key() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::generate(alg).unwrap();
            let raw = kp.private_key().as_raw_bytes().unwrap();

            let from_raw = PqdsaKeyPair::from_raw_private_key(alg, raw.as_ref()).unwrap();
            assert!(from_raw.seed().is_err());

            let pkcs8 = pkcs8v1_with_private_key(&kp, &der(0x04, raw.as_ref()));
            let from_pkcs8 = PqdsaKeyPair::from_pkcs8(alg, &pkcs8).unwrap();
            assert_eq!(kp.public_key().as_ref(), from_pkcs8.public_key().as_ref());
            assert!(from_pkcs8.seed().is_err());
        }
    }

    // The `both` encoding holds the seed and the expanded private key.
    #[test]
    fn test_seed_available_for_pkcs8_with_both() {
        for &alg in TEST_ALGORITHMS {
            let kp = PqdsaKeyPair::generate(alg).unwrap();
            let seed = kp.seed().unwrap();
            let raw = kp.private_key().as_raw_bytes().unwrap();

            let both = [der(0x04, seed.as_ref()), der(0x04, raw.as_ref())].concat();
            let pkcs8 = pkcs8v1_with_private_key(&kp, &der(0x30, &both));
            let from_pkcs8 = PqdsaKeyPair::from_pkcs8(alg, &pkcs8).unwrap();
            assert_eq!(from_pkcs8.seed().unwrap().as_ref(), seed.as_ref());
        }
    }

    #[test]
    fn test_debug() {
        for &alg in TEST_ALGORITHMS {
            let keypair = PqdsaKeyPair::generate(alg).unwrap();
            assert!(
                format!("{keypair:?}").starts_with("PqdsaKeyPair { algorithm: PqdsaSigningAlgorithm(PqdsaVerificationAlgorithm { id:"),
                "{keypair:?}"
            );
            let pubkey = keypair.public_key();
            assert!(
                format!("{pubkey:?}").starts_with("PqdsaPublicKey("),
                "{pubkey:?}"
            );
            let privkey = keypair.private_key();
            assert!(
                format!("{privkey:?}").starts_with("PqdsaPrivateKey("),
                "{privkey:?}"
            );
        }
    }
}
