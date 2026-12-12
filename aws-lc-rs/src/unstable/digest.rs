// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Unstable digest algorithms and extendable-output functions.
//!
//! [`KECCAK256`] is used with [`crate::digest::digest`] and
//! [`crate::digest::Context`] exactly like the stable algorithms. It is
//! unavailable with the `fips` feature.
//!
//! [`shake128`], [`shake256`], [`Shake128`] and [`Shake256`] implement the SHAKE
//! extendable-output functions (XOFs) of [FIPS 202], whose output length is chosen by
//! the caller.
//!
//! # Example
//!
//! ```
//! use aws_lc_rs::unstable::digest::{shake256, Shake256};
//!
//! // One-shot: fill a buffer of any length.
//! let mut one_shot = [0u8; 64];
//! shake256(b"hello, world", &mut one_shot);
//!
//! // Incremental: absorb in pieces, then squeeze in pieces.
//! let mut ctx = Shake256::new();
//! ctx.update(b"hello, ");
//! ctx.update(b"world");
//! let mut reader = ctx.finalize_xof();
//! let mut first = [0u8; 32];
//! let mut second = [0u8; 32];
//! reader.squeeze(&mut first);
//! reader.squeeze(&mut second);
//!
//! assert_eq!(&one_shot[..32], &first);
//! assert_eq!(&one_shot[32..], &second);
//! ```
//!
//! [FIPS 202]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf

#[cfg(not(feature = "fips"))]
#[cfg_attr(aws_lc_rs_docsrs, doc(cfg(not(feature = "fips"))))]
pub use crate::digest::sha::{KECCAK256, KECCAK256_OUTPUT_LEN};

pub use crate::digest::shake::{
    shake128, shake256, Shake128, Shake256, ShakeReader, SHAKE128_BLOCK_LEN, SHAKE256_BLOCK_LEN,
};
