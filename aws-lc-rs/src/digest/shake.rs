// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! SHAKE128 and SHAKE256 extendable-output functions (XOFs) as specified in [FIPS 202].
//!
//! [FIPS 202]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf

use crate::aws_lc::{
    EVP_DigestFinalXOF, EVP_DigestSqueeze, EVP_DigestUpdate, EVP_shake128, EVP_shake256, EVP_MD,
};
use crate::digest::digest_ctx::DigestContext;
use crate::error::Unspecified;
use crate::fips::indicator_check;
use crate::ptr::ConstPointer;
use core::fmt;

/// The rate (internal block length) of SHAKE128, in bytes.
pub const SHAKE128_BLOCK_LEN: usize = 168;

/// The rate (internal block length) of SHAKE256, in bytes.
pub const SHAKE256_BLOCK_LEN: usize = 136;

#[derive(Clone, Copy)]
enum ShakeId {
    Shake128,
    Shake256,
}

impl ShakeId {
    fn evp_md(self) -> ConstPointer<'static, EVP_MD> {
        unsafe {
            ConstPointer::new_static(match self {
                ShakeId::Shake128 => EVP_shake128(),
                ShakeId::Shake256 => EVP_shake256(),
            })
        }
        .expect("SHAKE digest not found")
    }
}

/// Absorbing state shared by [`Shake128`] and [`Shake256`].
#[derive(Clone)]
struct XofContext {
    digest_ctx: DigestContext,
}

impl XofContext {
    fn new(id: ShakeId) -> Self {
        Self {
            digest_ctx: DigestContext::new_with_md(&id.evp_md())
                .expect("failed to initialize SHAKE context"),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.try_update(data).expect("digest update failed");
    }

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

    fn finish(mut self, output: &mut [u8]) {
        self.try_finish(output).expect("EVP_DigestFinalXOF failed");
    }

    fn try_finish(&mut self, output: &mut [u8]) -> Result<(), Unspecified> {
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
}

/// Computes SHAKE128 of `data`, filling all of `output`.
///
/// The output length is chosen by the caller through the length of `output`.
/// Producing a shorter output yields a prefix of a longer one.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::unstable::digest::shake128;
///
/// let mut output = [0u8; 32];
/// shake128(b"", &mut output);
/// assert_eq!(
///     output,
///     [
///         0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
///         0x85, 0x3e, 0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88, 0xeb, 0x1a, 0x6e, 0xac,
///         0xfa, 0x66, 0xef, 0x26,
///     ]
/// );
/// ```
///
/// # Panics
/// Panics if the underlying AWS-LC calls fail, which is not expected in practice.
//
// # FIPS
// Approved when used with the `fips` feature.
#[inline]
pub fn shake128(data: &[u8], output: &mut [u8]) {
    let mut ctx = Shake128::new();
    ctx.update(data);
    ctx.finish(output);
}

/// Computes SHAKE256 of `data`, filling all of `output`.
///
/// The output length is chosen by the caller through the length of `output`.
/// Producing a shorter output yields a prefix of a longer one.
///
/// # Examples
///
/// ```
/// use aws_lc_rs::unstable::digest::shake256;
///
/// let mut output = [0u8; 32];
/// shake256(b"", &mut output);
/// assert_eq!(
///     output,
///     [
///         0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
///         0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
///         0x6e, 0xd5, 0x76, 0x2f,
///     ]
/// );
/// ```
///
/// # Panics
/// Panics if the underlying AWS-LC calls fail, which is not expected in practice.
//
// # FIPS
// Approved when used with the `fips` feature.
#[inline]
pub fn shake256(data: &[u8], output: &mut [u8]) {
    let mut ctx = Shake256::new();
    ctx.update(data);
    ctx.finish(output);
}

macro_rules! shake_context {
    ($name:ident, $one_shot:ident, $id:expr, $alg_name:literal) => {
        #[doc = concat!("An incremental ", $alg_name, " context.")]
        ///
        /// Input is absorbed with [`Self::update`]. Output is then produced either all at
        /// once with [`Self::finish`], or in any number of steps by converting the context
        /// with [`Self::finalize_xof`] and calling [`ShakeReader::squeeze`] repeatedly.
        /// Once squeezing begins no more input can be absorbed, which the type system
        /// enforces.
        ///
        /// # Examples
        ///
        /// ```
        #[doc = concat!("use aws_lc_rs::unstable::digest::{", stringify!($name), ", ", stringify!($one_shot), "};")]
        ///
        #[doc = concat!("let mut ctx = ", stringify!($name), "::new();")]
        /// ctx.update(b"hello, ");
        /// ctx.update(b"world");
        ///
        /// let mut reader = ctx.finalize_xof();
        /// let mut first = [0u8; 16];
        /// let mut second = [0u8; 48];
        /// reader.squeeze(&mut first);
        /// reader.squeeze(&mut second);
        ///
        /// let mut all = [0u8; 64];
        #[doc = concat!(stringify!($one_shot), "(b\"hello, world\", &mut all);")]
        /// assert_eq!(&all[..16], &first);
        /// assert_eq!(&all[16..], &second);
        /// ```
        #[derive(Clone)]
        pub struct $name {
            ctx: XofContext,
        }

        impl $name {
            #[doc = concat!("Constructs a new ", $alg_name, " context.")]
            ///
            /// # Panics
            /// Panics if AWS-LC fails to initialize the context, which is not expected in
            /// practice.
            #[must_use]
            pub fn new() -> Self {
                Self {
                    ctx: XofContext::new($id),
                }
            }

            /// Absorbs all the data in `data`.
            ///
            /// # Panics
            /// Panics if AWS-LC fails to absorb the data, which is not expected in practice.
            #[inline]
            pub fn update(&mut self, data: &[u8]) {
                self.ctx.update(data);
            }

            /// Finalizes the context and fills all of `output` in a single call.
            ///
            /// The result equals that of the one-shot function on the concatenation of all
            /// absorbed input.
            ///
            /// # Panics
            /// Panics if AWS-LC fails to produce the output, which is not expected in
            /// practice.
            //
            // # FIPS
            // Approved when used with the `fips` feature.
            #[inline]
            pub fn finish(self, output: &mut [u8]) {
                self.ctx.finish(output);
            }

            /// Finalizes absorption and returns a reader that squeezes output incrementally.
            //
            // # FIPS
            // AWS-LC does not set the FIPS service indicator for incremental squeezing; use
            // `finish` (or the one-shot function) when an approved service is required.
            #[inline]
            #[must_use]
            pub fn finalize_xof(self) -> ShakeReader {
                ShakeReader {
                    ctx: self.ctx,
                    name: $alg_name,
                }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

shake_context!(Shake128, shake128, ShakeId::Shake128, "SHAKE128");
shake_context!(Shake256, shake256, ShakeId::Shake256, "SHAKE256");

/// Squeezes output from a finalized [`Shake128`] or [`Shake256`] context.
///
/// Successive calls to [`Self::squeeze`] continue the output stream, so squeezing
/// `n` and then `m` bytes yields the same bytes as squeezing `n + m` bytes at once.
#[derive(Clone)]
pub struct ShakeReader {
    ctx: XofContext,
    name: &'static str,
}

impl ShakeReader {
    /// Fills all of `output` with the next bytes of the output stream.
    ///
    /// # Panics
    /// Panics if AWS-LC fails to produce the output, which is not expected in practice.
    //
    // # FIPS
    // AWS-LC does not set the FIPS service indicator for incremental squeezing, so this
    // call is reported as non-approved.
    #[inline]
    pub fn squeeze(&mut self, output: &mut [u8]) {
        self.try_squeeze(output).expect("EVP_DigestSqueeze failed");
    }

    fn try_squeeze(&mut self, output: &mut [u8]) -> Result<(), Unspecified> {
        if 1 != indicator_check!(unsafe {
            EVP_DigestSqueeze(
                self.ctx.digest_ctx.as_mut_ptr(),
                output.as_mut_ptr(),
                output.len(),
            )
        }) {
            return Err(Unspecified);
        }
        Ok(())
    }
}

impl fmt::Debug for ShakeReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShakeReader")
            .field("algorithm", &self.name)
            .finish_non_exhaustive()
    }
}
