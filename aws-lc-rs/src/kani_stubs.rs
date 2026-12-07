// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Models of *AWS-LC* functions for the Kani proof harnesses.
//!
//! Kani cannot analyze *AWS-LC*, so a harness that reaches one of its functions fails unless
//! that function is replaced by a model. Each model here states what the Rust code may assume
//! about the C function: the memory it reads and writes, and the values it returns. Kani then
//! checks the calling code against that, including that every pointer and length it passes is
//! valid for the accesses the model makes.
//!
//! A proof is only as strong as the models it uses. Keep each one no stronger than the C
//! function's documented contract, and leave results unconstrained (`kani::any()`) wherever
//! the contract does not fix them.
//!
//! To use the models, annotate a harness with `#[kani::use_stub_set(crate::kani_stubs::aws_lc)]`
//! and run Kani with `-Z stubbing`.

// The models are referenced only from the stub set, which rustc does not count as a use.
#![allow(dead_code, non_snake_case)]

use crate::aws_lc::AES_KEY;
use core::ffi::{c_int, c_uint, c_void};
use core::mem::MaybeUninit;

kani::stub_set!(pub aws_lc,
    stub(crate::aws_lc::AES_set_encrypt_key, crate::kani_stubs::AES_set_encrypt_key),
    stub(crate::aws_lc::AES_wrap_key, crate::kani_stubs::AES_wrap_key),
    stub(crate::aws_lc::OPENSSL_cleanse, crate::kani_stubs::OPENSSL_cleanse),
);

/// Reads `len` bytes at `ptr`, so that Kani checks the pointer is valid for all of them.
unsafe fn read_bytes(ptr: *const u8, len: usize) {
    for i in 0..len {
        let _ = ptr.add(i).read();
    }
}

/// Returns a negative value if `bits` is not an AES key size. Otherwise reads `bits / 8` bytes
/// at `key` and checks the schedule storage without promising that every round key is initialized.
pub(crate) unsafe fn AES_set_encrypt_key(
    key: *const u8,
    bits: c_uint,
    aeskey: *mut AES_KEY,
) -> c_int {
    if bits != 128 && bits != 192 && bits != 256 {
        return kani::any_where(|result: &c_int| *result < 0);
    }
    read_bytes(key, (bits / 8) as usize);
    aeskey
        .cast::<MaybeUninit<AES_KEY>>()
        .write(MaybeUninit::uninit());
    0
}

/// Returns -1 if `in_len` is not a multiple of 8 between 16 and `INT_MAX - 8`, and may return
/// -1 for any other input. On success, accesses the opaque key schedule, reads `in_len` bytes
/// at `in_` and 8 bytes at `iv` unless null, writes `in_len + 8` bytes at `out`, and returns that length.
///
/// The function is not told how much space `out` has.
pub(crate) unsafe fn AES_wrap_key(
    key: *const AES_KEY,
    iv: *const u8,
    out: *mut u8,
    in_: *const u8,
    in_len: usize,
) -> c_int {
    let valid_len = in_len >= 16 && in_len % 8 == 0 && in_len <= c_int::MAX as usize - 8;
    if !valid_len || kani::any() {
        return -1;
    }
    let _ = key.cast::<MaybeUninit<AES_KEY>>().read();
    if !iv.is_null() {
        read_bytes(iv, 8);
    }
    read_bytes(in_, in_len);
    for i in 0..in_len + 8 {
        out.add(i).write(kani::any());
    }
    (in_len + 8) as c_int
}

/// Writes `len` zero bytes at `ptr`.
pub(crate) unsafe fn OPENSSL_cleanse(ptr: *mut c_void, len: usize) {
    ptr.cast::<u8>().write_bytes(0, len);
}
