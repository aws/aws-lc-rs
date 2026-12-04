// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use super::{check, Error, ErrorKind};
use crate::aws_lc::{
    EVP_DigestSignInit, EVP_PKEY_CTX_set_rsa_mgf1_md, EVP_PKEY_CTX_set_rsa_padding,
    EVP_PKEY_CTX_set_rsa_pss_saltlen, X509_REQ_set_pubkey, X509_REQ_sign_ctx, EVP_PKEY,
    EVP_PKEY_EC, EVP_PKEY_RSA, RSA_PKCS1_PADDING, RSA_PKCS1_PSS_PADDING, RSA_PSS_SALTLEN_DIGEST,
    X509_REQ,
};
use crate::digest::digest_ctx::DigestContext;
use crate::digest::{match_digest_type, AlgorithmID};
use crate::fips::indicator_check;
use crate::ptr::LcPtr;
use crate::signature::{
    EcdsaKeyPair, RsaEncoding, RsaKeyPair, RsaPssSaltLength, RsaSignatureEncoding,
    RsaSignaturePadding,
};
use core::ffi::c_int;
use core::ptr::null_mut;

/// A borrowed signing key and its algorithm for CSR generation.
///
/// Neither construction nor signing exports, serializes, or re-imports the private key.
#[derive(Clone, Copy, Debug)]
pub struct CsrSigningKey<'a>(SigningKey<'a>);

#[derive(Clone, Copy, Debug)]
enum SigningKey<'a> {
    Rsa(&'a RsaKeyPair, &'a RsaSignatureEncoding),
    Ecdsa(&'a EcdsaKeyPair),
}

impl<'a> CsrSigningKey<'a> {
    /// Borrows an RSA key pair and selects PKCS#1 v1.5 or PSS via `encoding`.
    ///
    /// Signing requires an `rsaEncryption` key, even when using PSS padding. An `id-RSASSA-PSS`
    /// key is not accepted because its restrictions cannot be preserved by CSR generation.
    ///
    /// PSS uses the signature digest for MGF1. Digest-length and maximum-length salts are
    /// supported; a custom salt length is accepted only if it equals the digest length.
    /// A digest-length salt is required for FIPS approval.
    #[must_use]
    pub fn rsa(key: &'a RsaKeyPair, encoding: &'a dyn RsaEncoding) -> Self {
        Self(SigningKey::Rsa(key, encoding.encoding()))
    }

    /// Borrows an ECDSA key pair and uses its configured curve and digest.
    ///
    /// PKCS#10 always uses the ASN.1 DER ECDSA signature format, even when `key` is
    /// configured to return fixed-format signatures from [`EcdsaKeyPair::sign`]. The
    /// key's configuration is unchanged.
    #[must_use]
    pub fn ecdsa(key: &'a EcdsaKeyPair) -> Self {
        Self(SigningKey::Ecdsa(key))
    }

    pub(super) fn sign_request(self, request: &mut LcPtr<X509_REQ>) -> Result<(), Error> {
        let (pkey, key_type, digest, rsa) = match self.0 {
            SigningKey::Rsa(key, encoding) => (
                key.evp_pkey(),
                EVP_PKEY_RSA,
                encoding.digest_algorithm(),
                Some(encoding),
            ),
            SigningKey::Ecdsa(key) => (
                key.evp_pkey(),
                EVP_PKEY_EC,
                key.algorithm().digest_algorithm(),
                None,
            ),
        };
        check_key_type(pkey, key_type)?;
        if !matches!(
            digest.id,
            AlgorithmID::SHA224 | AlgorithmID::SHA256 | AlgorithmID::SHA384 | AlgorithmID::SHA512
        ) {
            return Err(ErrorKind::UnsupportedAlgorithm.into());
        }
        let md = match_digest_type(&digest.id).as_const_ptr();
        let salt_len = rsa
            .filter(|encoding| encoding.padding() == RsaSignaturePadding::PSS)
            .map(pss_salt_length)
            .transpose()?;

        let mut ctx = DigestContext::new_uninit();
        let mut pctx = null_mut();
        // DigestSignInit borrows the key (updating its refcount), and set_pubkey copies only
        // the public portion. Neither call mutates the borrowed key's material or settings.
        let pkey = unsafe { pkey.as_mut_unsafe_ptr() };
        check(unsafe { EVP_DigestSignInit(ctx.as_mut_ptr(), &mut pctx, md, null_mut(), pkey) })?;
        if rsa.is_some() {
            if let Some(salt_len) = salt_len {
                check(unsafe { EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) })?;
                check(unsafe { EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) })?;
                check(unsafe { EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, salt_len) })?;
            } else {
                check(unsafe { EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) })?;
            }
        }
        check(unsafe { X509_REQ_set_pubkey(request.as_mut_ptr(), pkey) })?;
        // The native routine writes the AlgorithmIdentifier and the matching signature together.
        let len =
            indicator_check!(unsafe { X509_REQ_sign_ctx(request.as_mut_ptr(), ctx.as_mut_ptr()) });
        if len <= 0 {
            return Err(ErrorKind::BackendFailure.into());
        }
        Ok(())
    }
}

fn check_key_type(pkey: &LcPtr<EVP_PKEY>, expected_type: c_int) -> Result<(), Error> {
    // Compare the exact type, not the RSA family: stripping RSASSA-PSS key parameters would
    // turn an algorithm-restricted key into an unrestricted rsaEncryption key.
    if pkey.as_const().id() == expected_type {
        Ok(())
    } else {
        Err(ErrorKind::UnsupportedAlgorithm.into())
    }
}

fn pss_salt_length(encoding: &RsaSignatureEncoding) -> Result<c_int, Error> {
    // For signing, -2 selects the maximum salt. The X.509 signer emits its actual length,
    // ceil((modBits - 1) / 8) - digestLen - 2, not the sentinel itself.
    const MAX_SALT_WHEN_SIGNING: c_int = -2;
    match encoding.pss_salt_length() {
        RsaPssSaltLength::Digest => Ok(RSA_PSS_SALTLEN_DIGEST),
        RsaPssSaltLength::Max => Ok(MAX_SALT_WHEN_SIGNING),
        RsaPssSaltLength::Custom(n)
            if usize::from(n) == encoding.digest_algorithm().output_len() =>
        {
            Ok(RSA_PSS_SALTLEN_DIGEST)
        }
        RsaPssSaltLength::Custom(_) => Err(ErrorKind::InvalidParameter.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{check_key_type, ErrorKind, LcPtr, EVP_PKEY, EVP_PKEY_RSA};
    use crate::aws_lc::EVP_PKEY_RSA_PSS;

    #[test]
    fn restricted_rsa_pss_key_is_not_an_unrestricted_rsa_key() {
        // RsaKeyPair's public constructors cannot import an id-RSASSA-PSS key. Exercise the
        // signer guard directly with a native key restricted to SHA-256/MGF1-SHA-256 and a
        // minimum 32-byte salt.
        let fixtures = include_str!("../../../../tests/data/rsa_pss_public_key_tests.txt");
        let der = fixtures
            .lines()
            .skip_while(|line| *line != "KeyParams = SHA256/SHA256/32")
            .find_map(|line| line.strip_prefix("Key = "))
            .unwrap();
        let key = LcPtr::<EVP_PKEY>::parse_rfc5280_public_key(
            &hex::decode(der).unwrap(),
            EVP_PKEY_RSA_PSS,
        )
        .unwrap();
        assert_eq!(
            check_key_type(&key, EVP_PKEY_RSA).unwrap_err().kind(),
            ErrorKind::UnsupportedAlgorithm
        );
    }
}
