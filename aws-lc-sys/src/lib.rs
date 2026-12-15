// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![cfg_attr(not(clippy), allow(unexpected_cfgs))]
#![cfg_attr(not(clippy), allow(unknown_lints))]

#[allow(unused_macros)]
macro_rules! use_bindings {
    ($bindings:ident) => {
        mod $bindings;
        pub use $bindings::*;
    };
}

macro_rules! platform_binding {
    ($platform:ident, $platform_crypto:ident) => {
        #[cfg(all($platform, not(feature = "ssl"), not(use_bindgen_pregenerated)))]
        use_bindings!($platform_crypto);
    };
}

platform_binding!(universal, universal_crypto);

platform_binding!(aarch64_linux_android, aarch64_linux_android_crypto);
platform_binding!(aarch64_apple_darwin, aarch64_apple_darwin_crypto);
platform_binding!(aarch64_pc_windows_msvc, aarch64_pc_windows_msvc_crypto);
platform_binding!(aarch64_unknown_linux_gnu, aarch64_unknown_linux_gnu_crypto);
platform_binding!(
    aarch64_unknown_linux_musl,
    aarch64_unknown_linux_musl_crypto
);
platform_binding!(i686_pc_windows_msvc, i686_pc_windows_msvc_crypto);
platform_binding!(i686_unknown_linux_gnu, i686_unknown_linux_gnu_crypto);
platform_binding!(
    riscv64gc_unknown_linux_gnu,
    riscv64gc_unknown_linux_gnu_crypto
);
platform_binding!(x86_64_apple_darwin, x86_64_apple_darwin_crypto);
platform_binding!(x86_64_pc_windows_gnu, x86_64_pc_windows_gnu_crypto);
platform_binding!(x86_64_pc_windows_msvc, x86_64_pc_windows_msvc_crypto);
platform_binding!(x86_64_unknown_linux_gnu, x86_64_unknown_linux_gnu_crypto);
platform_binding!(x86_64_unknown_linux_musl, x86_64_unknown_linux_musl_crypto);

#[cfg(use_bindgen_pregenerated)]
#[allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::default_trait_access,
    clippy::doc_markdown,
    clippy::must_use_candidate,
    clippy::possible_missing_else,
    clippy::ptr_as_ptr,
    clippy::ptr_offset_with_cast,
    clippy::pub_underscore_fields,
    clippy::semicolon_if_nothing_returned,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::used_underscore_binding,
    clippy::useless_transmute,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unpredictable_function_pointer_comparisons,
    unused_imports
)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}
#[cfg(use_bindgen_pregenerated)]
pub use generated::*;

#[cfg(not(aws_lc_has_native_private_seed))]
#[path = "../sys-common/src/private_seed.rs"]
mod private_seed;
#[cfg(not(aws_lc_has_native_private_seed))]
pub use private_seed::EVP_PKEY_get_private_seed;

#[allow(non_snake_case, clippy::cast_possible_wrap)]
#[must_use]
pub fn ERR_GET_LIB(packed_error: u32) -> i32 {
    ((packed_error >> 24) & 0xFF) as i32
}

#[allow(non_snake_case, clippy::cast_possible_wrap)]
#[must_use]
pub fn ERR_GET_REASON(packed_error: u32) -> i32 {
    (packed_error & 0x0FFF) as i32
}

#[allow(non_snake_case)]
#[must_use]
pub fn ERR_GET_FUNC(_packed_error: u32) -> i32 {
    // AWS-LC packed errors have no function-code field (see
    // `ERR_GET_FUNC` in `openssl/err.h`, which likewise discards the
    // argument), so this is always 0 by design, not a stubbed-out lookup.
    0
}

// The pregenerated/bindgen bindings declare `ERR_GET_{LIB,REASON,FUNC}_RUST`
// (from `include/rust_wrapper.h`, prefixed with this crate's symbol prefix)
// as wrappers over the inline `ERR_GET_*` macros above, but no bundled C
// source defines them. Define them here in Rust so referencing the declared
// symbols links instead of failing with an undefined symbol. Keep the
// `aws_lc_0_48_0_` prefix in sync with `prefix_string()` in the builder
// for this crate version.
#[no_mangle]
pub extern "C" fn aws_lc_0_48_0_ERR_GET_LIB_RUST(packed_error: u32) -> i32 {
    ERR_GET_LIB(packed_error)
}

#[no_mangle]
pub extern "C" fn aws_lc_0_48_0_ERR_GET_REASON_RUST(packed_error: u32) -> i32 {
    ERR_GET_REASON(packed_error)
}

#[no_mangle]
pub extern "C" fn aws_lc_0_48_0_ERR_GET_FUNC_RUST(packed_error: u32) -> i32 {
    ERR_GET_FUNC(packed_error)
}

#[cfg(feature = "all-bindings")]
use core::ffi::{c_char, c_long, c_void};

/// Returns a memory BIO's length and writes a pointer to its contents to `pp`.
///
/// # Safety
///
/// `b` must point to a valid memory BIO, and `pp` must be non-null, properly
/// aligned, and valid for writing a `*mut c_char`. The data pointer written to
/// `*pp` borrows the BIO's contents and must not be used after the BIO is modified
/// or freed. `*pp` may be null (for example, when the BIO is empty), so check it
/// before building a slice from it, even if the returned length is zero.
///
/// ```compile_fail,E0133
/// aws_lc_sys::BIO_get_mem_data(core::ptr::null_mut(), core::ptr::null_mut());
/// ```
#[cfg(feature = "all-bindings")]
#[allow(non_snake_case)]
pub unsafe fn BIO_get_mem_data(b: *mut BIO, pp: *mut *mut c_char) -> c_long {
    unsafe { BIO_ctrl(b, BIO_CTRL_INFO, 0, pp.cast::<c_void>()) }
}

pub fn init() {
    unsafe { CRYPTO_library_init() }
}

/// Always `0`: `aws-lc-sys` does not track an AWS-LC FIPS release branch.
#[must_use]
pub const fn fips_version() -> u32 {
    0
}
