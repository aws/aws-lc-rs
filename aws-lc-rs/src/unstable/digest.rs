// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Unstable digest algorithms and extendable-output functions.
//!
#![cfg_attr(
    not(feature = "fips"),
    doc = "[`KECCAK256`] is used with [`crate::digest::digest`] and [`crate::digest::Context`] \
           exactly like the stable algorithms. It is unavailable with the `fips` feature."
)]
//!
//! [`SHAKE128`] and [`SHAKE256`] are the SHAKE extendable-output functions (XOFs) of
//! [FIPS 202], whose output length is chosen by the caller. They are used with [`xof`]
//! and [`XofContext`] much like the stable algorithms are used with
//! [`crate::digest::digest`] and [`crate::digest::Context`].
//!
//! # Example
//!
//! ```
//! use aws_lc_rs::unstable::digest;
//!
//! // Using `digest::xof`
//! let mut one_shot = [0u8; 64];
//! digest::xof(&digest::SHAKE256, b"hello, world", &mut one_shot);
//!
//! // Using `digest::XofContext`, squeezing the output in pieces
//! let mut ctx = digest::XofContext::new(&digest::SHAKE256);
//! ctx.update(b"hello");
//! ctx.update(b", ");
//! ctx.update(b"world");
//! let mut reader = ctx.into_reader();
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

pub use crate::digest::xof::{xof, XofAlgorithm, XofContext, XofReader, SHAKE128, SHAKE256};
