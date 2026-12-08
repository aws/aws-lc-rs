// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use crate::{
    CBB_finish, CBB_init_fixed, ERR_peek_error, ERR_peek_last_error, ERR_put_error,
    EVP_PKEY_get_raw_private_key, EVP_PKEY_id, EVP_marshal_private_key, OPENSSL_cleanse, CBB,
    ERR_GET_LIB, ERR_GET_REASON, ERR_LIB_CRYPTO, ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER,
    EVP_PKEY, EVP_PKEY_PQDSA, EVP_R_BUFFER_TOO_SMALL, EVP_R_DECODE_ERROR, EVP_R_NOT_A_PRIVATE_KEY,
    EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE,
};
use core::ffi::c_int;
use core::mem::MaybeUninit;
use core::ptr;

// RFC 9881: all three ML-DSA seed-only PrivateKeyInfo encodings are 54 bytes.
const DER_LEN: usize = 54;
struct SeedDer([u8; DER_LEN]);

impl Drop for SeedDer {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) };
    }
}

#[rustfmt::skip]
fn mldsa_seed(der: &[u8]) -> Option<&[u8; 32]> {
    match der {
        [0x30, 0x34,                 // PrivateKeyInfo SEQUENCE
         0x02, 0x01, 0x00,           // version 0 (v1)
         0x30, 0x0b, 0x06, 0x09,     // AlgorithmIdentifier: OID without parameters
         0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11..=0x13, // id-ml-dsa-{44,65,87}
         0x04, 0x22,                 // privateKey OCTET STRING
         0x80, 0x20, seed @ ..]      // seed [0] IMPLICIT OCTET STRING (SIZE (32))
            => seed.try_into().ok(),
        _ => None,
    }
}

// Like OPENSSL_PUT_ERROR, records the call site. `as _`: the constants' signedness varies.
macro_rules! fail {
    ($lib:ident, $reason:ident) => {{
        unsafe {
            ERR_put_error(
                $lib as _,
                0,
                $reason as _,
                concat!(file!(), "\0").as_ptr().cast(),
                line!(),
            );
        }
        0
    }};
}

/// Returns 1 and writes the stored private seed, or returns 0 on error. If `out` is null,
/// only its required length is written. On AWS-LC 4.x, only ML-DSA keys can retain a seed.
/// This Rust fallback does not add a symbol to the linked C library. If an expanded-only
/// ML-DSA key is queried with errors already queued, the 4.x encoder's
/// `EVP_R_NOT_A_PRIVATE_KEY` is left on the queue.
///
/// # Safety
/// Non-null `key` must point to a live `EVP_PKEY`. Non-null `out_len` must be writable and,
/// if `out` is non-null, contain the capacity of `out` in bytes. The output buffers must be
/// valid for writing and must not overlap each other or `key`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn EVP_PKEY_get_private_seed(
    key: *const EVP_PKEY,
    out: *mut u8,
    out_len: *mut usize,
) -> c_int {
    if key.is_null() || out_len.is_null() {
        return fail!(ERR_LIB_CRYPTO, ERR_R_PASSED_NULL_PARAMETER);
    }
    if unsafe { EVP_PKEY_id(key) } != EVP_PKEY_PQDSA as c_int {
        return fail!(ERR_LIB_EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    }

    // This public API checks for a populated private key before the 4.x encoder uses it.
    let mut raw_len = 0;
    if unsafe { EVP_PKEY_get_raw_private_key(key, ptr::null_mut(), &mut raw_len) } != 1 {
        return 0;
    }

    let mut der = SeedDer([0; DER_LEN]);
    let mut cbb = MaybeUninit::<CBB>::uninit();
    // A fixed CBB needs no cleanup and never reallocates the secret into another buffer.
    if unsafe { CBB_init_fixed(cbb.as_mut_ptr(), der.0.as_mut_ptr(), der.0.len()) } != 1 {
        return 0;
    }
    let queue_was_empty = unsafe { ERR_peek_error() } == 0;
    if unsafe { EVP_marshal_private_key(cbb.as_mut_ptr(), key) } != 1 {
        // 4.x reports NOT_A_PRIVATE_KEY for an expanded-only private key. Translate that
        // diagnostic on a fresh queue. Otherwise leave the encoder's single error in place:
        // the public ERR API cannot remove just the newest error without a caller-owned mark.
        if queue_was_empty {
            let err = unsafe { ERR_peek_last_error() };
            if ERR_GET_LIB(err) == ERR_LIB_EVP as c_int
                && ERR_GET_REASON(err) == EVP_R_NOT_A_PRIVATE_KEY as c_int
            {
                unsafe { crate::ERR_get_error() };
                return fail!(ERR_LIB_EVP, EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
            }
        }
        return 0;
    }
    let mut len = 0;
    if unsafe { CBB_finish(cbb.as_mut_ptr(), ptr::null_mut(), &mut len) } != 1 {
        return 0;
    }
    let Some(seed) = der.0.get(..len).and_then(mldsa_seed) else {
        return fail!(ERR_LIB_EVP, EVP_R_DECODE_ERROR);
    };

    if !out.is_null() {
        if unsafe { *out_len } < seed.len() {
            return fail!(ERR_LIB_EVP, EVP_R_BUFFER_TOO_SMALL);
        }
        unsafe { ptr::copy_nonoverlapping(seed.as_ptr(), out, seed.len()) };
    }
    unsafe { *out_len = seed.len() };
    1
}

#[cfg(test)]
mod tests {
    use super::mldsa_seed;

    #[test]
    fn accepts_only_the_complete_seed_choice() {
        // PrivateKeyInfo for id-ml-dsa-44, with a known seed.
        let mut der = b"\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x04\x22\x80\x20".to_vec();
        let seed = [0x5a; 32];
        der.extend_from_slice(&seed);
        assert_eq!(mldsa_seed(&der), Some(&seed));
        assert!(mldsa_seed(&der[..der.len() - 1]).is_none());
        der.push(0);
        assert!(mldsa_seed(&der).is_none());
        der.pop();
        for wrong_tag in [0x04, 0x30] {
            // expandedKey and both
            der[20] = wrong_tag;
            assert!(mldsa_seed(&der).is_none());
        }
    }
}
