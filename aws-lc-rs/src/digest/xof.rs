// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Extendable-output functions (XOFs): SHAKE128 and SHAKE256 as specified in [FIPS 202].
//!
//! [FIPS 202]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf

use crate::aws_lc::{
    EVP_DigestFinalXOF, EVP_DigestSqueeze, EVP_DigestUpdate, EVP_shake128, EVP_shake256, EVP_MD,
};
use crate::derive_debug_via_id;
use crate::digest::digest_ctx::DigestContext;
use crate::error::Unspecified;
use crate::fips::indicator_check;
use crate::ptr::ConstPointer;

/// The length of a block (the rate) for SHAKE128, in bytes.
const SHAKE128_BLOCK_LEN: usize = 168;

/// The length of a block (the rate) for SHAKE256, in bytes.
const SHAKE256_BLOCK_LEN: usize = 136;

/// SHAKE128 as specified in [FIPS 202].
///
/// [FIPS 202]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf
pub const SHAKE128: XofAlgorithm = XofAlgorithm {
    block_len: SHAKE128_BLOCK_LEN,
    id: XofAlgorithmId::SHAKE128,
};

/// SHAKE256 as specified in [FIPS 202].
///
/// [FIPS 202]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf
pub const SHAKE256: XofAlgorithm = XofAlgorithm {
    block_len: SHAKE256_BLOCK_LEN,
    id: XofAlgorithmId::SHAKE256,
};

/// An extendable-output function (XOF).
///
/// Unlike a [`crate::digest::Algorithm`], an XOF has no fixed output length:
/// the caller chooses it through the length of the output buffer.
pub struct XofAlgorithm {
    block_len: usize,
    id: XofAlgorithmId,
}

impl XofAlgorithm {
    /// The internal block length (the rate), in bytes.
    #[inline]
    #[must_use]
    pub fn block_len(&self) -> usize {
        self.block_len
    }

    fn evp_md(&self) -> ConstPointer<'static, EVP_MD> {
        unsafe {
            ConstPointer::new_static(match self.id {
                XofAlgorithmId::SHAKE128 => EVP_shake128(),
                XofAlgorithmId::SHAKE256 => EVP_shake256(),
            })
        }
        .unwrap_or_else(|()| panic!("Digest algorithm not found: {:?}", self.id))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum XofAlgorithmId {
    SHAKE128,
    SHAKE256,
}

impl PartialEq for XofAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for XofAlgorithm {}

derive_debug_via_id!(XofAlgorithm);

/// Computes `algorithm` over `data`, filling all of `output`.
///
/// The output length is chosen by the caller through the length of `output`. A shorter
/// output is a prefix of a longer one.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::{digest, test};
///
/// let expected_hex = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
/// let expected: Vec<u8> = test::from_hex(expected_hex).unwrap();
/// let mut actual = [0u8; 32];
/// digest::xof(&digest::SHAKE256, b"", &mut actual);
///
/// assert_eq!(&expected, &actual);
/// ```
///
/// # Panics
/// Panics if the underlying AWS-LC calls fail, which is not expected in practice.
///
/// # FIPS
/// AWS-LC sets the FIPS service indicator only when `output` is non-empty.
#[inline]
pub fn xof(algorithm: &'static XofAlgorithm, data: &[u8], output: &mut [u8]) {
    let mut ctx = XofContext::new(algorithm);
    ctx.update(data);
    ctx.finish(output);
}

/// A context for multi-step extendable-output function (XOF) calculations.
///
/// Input is absorbed with [`Self::update`]. Output is then produced either in a single
/// call with [`Self::finish`], or incrementally by converting the context with
/// [`Self::into_reader`] and calling [`XofReader::squeeze`] repeatedly. Both consume
/// the context, so no input can be absorbed once output has been produced.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::digest;
///
/// let mut one_shot = [0u8; 64];
/// digest::xof(&digest::SHAKE128, b"hello, world", &mut one_shot);
///
/// let mut ctx = digest::XofContext::new(&digest::SHAKE128);
/// ctx.update(b"hello");
/// ctx.update(b", ");
/// ctx.update(b"world");
///
/// let mut reader = ctx.into_reader();
/// let mut first = [0u8; 16];
/// let mut second = [0u8; 48];
/// reader.squeeze(&mut first);
/// reader.squeeze(&mut second);
///
/// assert_eq!(&one_shot[..16], &first);
/// assert_eq!(&one_shot[16..], &second);
/// ```
//
// # FIPS
// See `finish` and `XofReader::squeeze`.
#[derive(Clone)]
pub struct XofContext {
    algorithm: &'static XofAlgorithm,
    digest_ctx: DigestContext,
}

impl XofContext {
    /// Constructs a new context.
    ///
    /// # Panics
    ///
    /// `new` panics if it fails to initialize an aws-lc digest context for the given
    /// algorithm.
    #[must_use]
    pub fn new(algorithm: &'static XofAlgorithm) -> Self {
        Self {
            algorithm,
            digest_ctx: DigestContext::new_with_md(&algorithm.evp_md()).unwrap(),
        }
    }

    /// Absorbs all the data in `data`.
    ///
    /// # Panics
    /// Panics if the data cannot be absorbed, which is not expected in practice.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        Self::try_update(self, data).expect("digest update failed");
    }

    #[inline]
    fn try_update(&mut self, data: &[u8]) -> Result<(), Unspecified> {
        // Doesn't require boundary_check! guard
        if 1 != unsafe {
            EVP_DigestUpdate(
                self.digest_ctx.as_mut_ptr(),
                data.as_ptr().cast(),
                data.len(),
            )
        } {
            return Err(Unspecified);
        }
        Ok(())
    }

    /// Finalizes the calculation and fills all of `output`.
    ///
    /// `finish` consumes the context so it cannot be (mis-)used after `finish` has been
    /// called.
    ///
    /// # Panics
    /// Panics if the output cannot be produced, which is not expected in practice.
    ///
    /// # FIPS
    /// AWS-LC sets the FIPS service indicator only when `output` is non-empty.
    #[inline]
    pub fn finish(self, output: &mut [u8]) {
        Self::try_finish(self, output).expect("EVP_DigestFinalXOF failed");
    }

    #[inline]
    fn try_finish(mut self, output: &mut [u8]) -> Result<(), Unspecified> {
        if 1 != indicator_check!(unsafe {
            EVP_DigestFinalXOF(
                self.digest_ctx.as_mut_ptr(),
                output.as_mut_ptr(),
                output.len(),
            )
        }) {
            return Err(Unspecified);
        }
        Ok(())
    }

    /// Finalizes absorption and returns an [`XofReader`] that produces the output
    /// incrementally.
    ///
    /// `into_reader` consumes the context so no more input can be absorbed.
    /// If you need the FIPS service indicator, use [`Self::finish`] with non-empty output instead.
    #[inline]
    #[must_use]
    pub fn into_reader(self) -> XofReader {
        XofReader {
            algorithm: self.algorithm,
            digest_ctx: self.digest_ctx,
        }
    }

    /// The algorithm that this context is using.
    #[inline]
    #[must_use]
    pub fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for XofContext {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        f.debug_struct("XofContext")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Produces the output of an [`XofContext`] incrementally.
///
/// Successive calls to [`Self::squeeze`] continue the same output stream, so squeezing
/// `n` and then `m` bytes yields the same bytes as squeezing `n + m` bytes at once.
#[derive(Clone)]
pub struct XofReader {
    algorithm: &'static XofAlgorithm,
    digest_ctx: DigestContext,
}

impl XofReader {
    /// Fills all of `output` with the next bytes of the output stream.
    ///
    /// # Panics
    /// Panics if the output cannot be produced, which is not expected in practice.
    ///
    /// # FIPS
    /// AWS-LC does not set the FIPS service indicator for incremental squeezing. Use
    /// [`XofContext::finish`] or [`xof`] with non-empty output if you need an approved service.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        Self::try_squeeze(self, output).expect("EVP_DigestSqueeze failed");
    }

    #[inline]
    fn try_squeeze(&mut self, output: &mut [u8]) -> Result<(), Unspecified> {
        if 1 != indicator_check!(unsafe {
            EVP_DigestSqueeze(
                self.digest_ctx.as_mut_ptr(),
                output.as_mut_ptr(),
                output.len(),
            )
        }) {
            return Err(Unspecified);
        }
        Ok(())
    }

    /// The algorithm that this reader is using.
    #[inline]
    #[must_use]
    pub fn algorithm(&self) -> &'static XofAlgorithm {
        self.algorithm
    }
}

#[allow(clippy::missing_fields_in_debug)]
impl core::fmt::Debug for XofReader {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
        f.debug_struct("XofReader")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}
