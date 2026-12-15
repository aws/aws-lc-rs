// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use aws_lc_sys::{
    ERR_clear_error, ERR_get_error, ERR_peek_error, ERR_put_error, EVP_PKEY_free,
    EVP_PKEY_get_private_seed, EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key,
    EVP_PKEY_new, EVP_PKEY_new_raw_private_key, EVP_PKEY_pqdsa_new_raw_private_key,
    EVP_PKEY_pqdsa_new_raw_public_key, EVP_PKEY_set_type, ERR_GET_LIB, ERR_GET_REASON,
    ERR_LIB_USER, EVP_PKEY, EVP_PKEY_ED25519, EVP_PKEY_PQDSA, NID_MLDSA44,
};
use core::mem::MaybeUninit;
use core::ptr::{null, null_mut};

const ERR_LIB_EVP: i32 = aws_lc_sys::ERR_LIB_EVP as _;
// From openssl/evp_errors.h; the universal bindings omit EVP reason codes.
const EVP_R_BUFFER_TOO_SMALL: i32 = 100;
const EVP_R_NO_PARAMETERS_SET: i32 = 124;
const EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE: i32 = 125;
const EVP_R_NOT_A_PRIVATE_KEY: i32 = 130;

const SEED: [u8; 32] = *b"0123456789abcdefghijklmnopqrstuv";
const SENTINEL: u8 = 0xa5;

struct Pkey(*mut EVP_PKEY);

impl Pkey {
    fn new(key: *mut EVP_PKEY) -> Self {
        assert!(!key.is_null(), "key creation failed");
        Self(key)
    }

    fn mldsa44(private_key: &[u8]) -> Self {
        Self::new(unsafe {
            EVP_PKEY_pqdsa_new_raw_private_key(
                NID_MLDSA44 as _,
                private_key.as_ptr(),
                private_key.len(),
            )
        })
    }

    fn expanded_mldsa44(&self) -> Self {
        let mut len = self.raw_private_key_len();
        assert!(len > SEED.len());
        let mut expanded = vec![0; len];
        assert_eq!(
            unsafe { EVP_PKEY_get_raw_private_key(self.0, expanded.as_mut_ptr(), &mut len) },
            1
        );
        Self::mldsa44(&expanded[..len])
    }

    fn public_mldsa44(&self) -> Self {
        let mut len = 0;
        assert_eq!(
            unsafe { EVP_PKEY_get_raw_public_key(self.0, null_mut(), &mut len) },
            1
        );
        let mut public = vec![0; len];
        assert_eq!(
            unsafe { EVP_PKEY_get_raw_public_key(self.0, public.as_mut_ptr(), &mut len) },
            1
        );
        Self::new(unsafe {
            EVP_PKEY_pqdsa_new_raw_public_key(NID_MLDSA44 as _, public.as_ptr(), len)
        })
    }

    fn raw_private_key_len(&self) -> usize {
        let mut len = 0;
        assert_eq!(
            unsafe { EVP_PKEY_get_raw_private_key(self.0, null_mut(), &mut len) },
            1
        );
        len
    }
}

impl Drop for Pkey {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) };
    }
}

#[track_caller]
fn assert_evp_failure(reason: i32, call: impl FnOnce() -> i32) {
    unsafe { ERR_clear_error() };
    assert_eq!(call(), 0);
    let error = unsafe { ERR_get_error() };
    assert_eq!(ERR_GET_LIB(error), ERR_LIB_EVP);
    assert_eq!(ERR_GET_REASON(error), reason);
}

#[track_caller]
fn assert_seed_failure(key: &Pkey, reason: i32, raw_key_len: usize) {
    // Fit the raw key, but start with a different length to detect writes to out_len.
    let mut out = vec![SENTINEL; raw_key_len + 1];
    for ptr in [null_mut(), out.as_mut_ptr()] {
        let mut len = out.len();
        assert_evp_failure(reason, || unsafe {
            EVP_PKEY_get_private_seed(key.0, ptr, &mut len)
        });
        assert_eq!(len, out.len());
    }
    assert!(out.iter().all(|&byte| byte == SENTINEL));
}

#[track_caller]
fn assert_seed_unsupported(key: &Pkey, raw_key_len: usize) {
    assert_seed_failure(
        key,
        EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE,
        raw_key_len,
    );
}

#[test]
fn query_and_read() {
    let key = Pkey::mldsa44(&SEED);
    let mut len = 0;
    assert_eq!(
        unsafe { EVP_PKEY_get_private_seed(key.0, null_mut(), &mut len) },
        1
    );
    assert_eq!(len, SEED.len());

    let mut len = MaybeUninit::uninit();
    assert_eq!(
        unsafe { EVP_PKEY_get_private_seed(key.0, null_mut(), len.as_mut_ptr()) },
        1
    );
    // A successful size query initializes the length without reading it.
    assert_eq!(unsafe { len.assume_init() }, SEED.len());

    let mut out = [SENTINEL; SEED.len() + 8];
    for mut len in [SEED.len(), out.len()] {
        out.fill(SENTINEL);
        assert_eq!(
            unsafe { EVP_PKEY_get_private_seed(key.0, out.as_mut_ptr(), &mut len) },
            1
        );
        assert_eq!(len, SEED.len());
        assert_eq!(&out[..len], &SEED);
        assert_eq!(out[len..], [SENTINEL; 8]);
    }
}

#[test]
fn rejects_short_buffer() {
    let key = Pkey::mldsa44(&SEED);
    // Keep a full backing buffer so an erroneous full write can be detected safely.
    let mut out = [SENTINEL; SEED.len()];
    let mut len = out.len() - 1;
    assert_evp_failure(EVP_R_BUFFER_TOO_SMALL, || unsafe {
        EVP_PKEY_get_private_seed(key.0, out.as_mut_ptr(), &mut len)
    });
    assert_eq!(len, out.len() - 1);
    assert_eq!(out, [SENTINEL; SEED.len()]);
}

#[test]
fn rejects_expanded_unsupported_and_null() {
    let key = Pkey::mldsa44(&SEED);
    let expanded = key.expanded_mldsa44();
    assert_seed_unsupported(&expanded, expanded.raw_private_key_len());

    let ed25519 = Pkey::new(unsafe {
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519 as _, null_mut(), SEED.as_ptr(), SEED.len())
    });
    assert_seed_unsupported(&ed25519, SEED.len());

    let mut len = 0;
    assert_eq!(
        unsafe { EVP_PKEY_get_private_seed(null(), null_mut(), &mut len) },
        0
    );
    assert_eq!(
        unsafe { EVP_PKEY_get_private_seed(key.0, null_mut(), null_mut()) },
        0
    );
    unsafe { ERR_clear_error() };
}

#[test]
fn rejects_keys_without_a_private_key() {
    let public_only = Pkey::mldsa44(&SEED).public_mldsa44();
    assert_seed_failure(&public_only, EVP_R_NOT_A_PRIVATE_KEY, SEED.len());

    // The 4.x encoder that the fallback calls dereferences the key material unchecked.
    let empty = Pkey::new(unsafe { EVP_PKEY_new() });
    assert_eq!(
        unsafe { EVP_PKEY_set_type(empty.0, EVP_PKEY_PQDSA as _) },
        1
    );
    assert_seed_failure(&empty, EVP_R_NO_PARAMETERS_SET, SEED.len());
}

#[test]
fn expanded_key_preserves_queued_error() {
    let key = Pkey::mldsa44(&SEED).expanded_mldsa44();
    let mut len = 0;
    unsafe {
        ERR_clear_error();
        ERR_put_error(
            ERR_LIB_USER as _,
            0,
            1,
            concat!(file!(), "\0").as_ptr().cast(),
            line!(),
        );
        let caller_error = ERR_peek_error();
        assert_ne!(caller_error, 0);

        assert_eq!(EVP_PKEY_get_private_seed(key.0, null_mut(), &mut len), 0);
        // The caller's queued error is preserved first/in order, and the
        // expanded-key failure is translated to the native
        // NOT_SUPPORTED_FOR_THIS_KEYTYPE result (the fallback removes the
        // 4.x encoder's NOT_A_PRIVATE_KEY via an error-queue mark instead
        // of leaving it, or popping the caller's oldest error, behind).
        assert_eq!(ERR_get_error(), caller_error);
        let translated = ERR_get_error();
        assert_eq!(ERR_GET_LIB(translated), ERR_LIB_EVP);
        assert_eq!(
            ERR_GET_REASON(translated),
            EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE
        );
        assert_eq!(ERR_get_error(), 0);
    }
}

#[test]
fn success_leaves_no_armed_error_mark() {
    let key = Pkey::mldsa44(&SEED);
    let mut len = 0;
    unsafe {
        ERR_clear_error();
        ERR_put_error(
            ERR_LIB_USER as _,
            0,
            1,
            concat!(file!(), "\0").as_ptr().cast(),
            line!(),
        );
        assert_eq!(EVP_PKEY_get_private_seed(key.0, null_mut(), &mut len), 1);
        assert_eq!(len, SEED.len());
        // Queue a second error, then pop to mark with no mark set by us:
        // both errors must be drained (pop returns 0 = no mark found).
        // If the implementation left its internal mark armed on the
        // first error, this pop would stop there and leave it behind.
        ERR_put_error(
            ERR_LIB_USER as _,
            0,
            2,
            concat!(file!(), "\0").as_ptr().cast(),
            line!(),
        );
        assert_eq!(aws_lc_sys::ERR_pop_to_mark(), 0);
        assert_eq!(ERR_get_error(), 0);
    }
}

// Every AWS-LC release since 5.0.0 declares `EVP_PKEY_get_private_seed`, so the fallback being
// compiled against one means the builder failed to detect it.
#[cfg(not(aws_lc_has_native_private_seed))]
#[test]
fn fallback_implies_pre_5_aws_lc() {
    let version = core::str::from_utf8(aws_lc_sys::AWSLC_VERSION_NUMBER_STRING)
        .expect("UTF-8 AWS-LC version")
        .trim_end_matches('\0');
    let major: u32 = version
        .split('.')
        .next()
        .and_then(|major| major.parse().ok())
        .expect("numeric AWS-LC major version");
    assert!(
        major < 5,
        "AWS-LC {version} declares EVP_PKEY_get_private_seed, but the builder did not detect it"
    );
}

#[cfg(not(aws_lc_has_native_private_seed))]
#[test]
fn rejects_legacy_ml_kem() {
    use aws_lc_sys::{
        EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params, EVP_PKEY_CTX_new_id, EVP_PKEY_keygen,
        EVP_PKEY_keygen_init, EVP_PKEY_KEM, NID_MLKEM512,
    };

    let mut raw = null_mut();
    let generated = unsafe {
        let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM as _, null_mut());
        assert!(!ctx.is_null());
        let generated = EVP_PKEY_keygen_init(ctx) == 1
            && EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM512 as _) == 1
            && EVP_PKEY_keygen(ctx, &mut raw) == 1;
        EVP_PKEY_CTX_free(ctx);
        generated
    };
    assert!(generated, "ML-KEM-512 key generation failed");
    let key = Pkey::new(raw);
    assert_seed_unsupported(&key, key.raw_private_key_len());
}
