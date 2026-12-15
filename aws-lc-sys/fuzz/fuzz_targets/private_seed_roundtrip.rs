#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // ML-DSA seed-only private keys must retain their 32-byte seed:
    // building a key from arbitrary seed bytes, then reading the seed
    // back, must round-trip. This exercises the native
    // EVP_PKEY_get_private_seed (and, in fallback builds, the
    // sys-common Rust implementation including its DER parser).
    let mut seed = [0u8; 32];
    let take = data.len().min(seed.len());
    seed[..take].copy_from_slice(&data[..take]);

    unsafe {
        let key = aws_lc_sys::EVP_PKEY_pqdsa_new_raw_private_key(
            aws_lc_sys::NID_MLDSA44 as _,
            seed.as_ptr(),
            seed.len(),
        );
        if key.is_null() {
            return;
        }
        let mut len: usize = 0;
        let rc = aws_lc_sys::EVP_PKEY_get_private_seed(key, core::ptr::null_mut(), &mut len);
        if rc == 1 {
            assert_eq!(len, seed.len());
            let mut out = [0u8; 32];
            let mut out_len = out.len();
            let rc = aws_lc_sys::EVP_PKEY_get_private_seed(key, out.as_mut_ptr(), &mut out_len);
            assert_eq!(rc, 1);
            assert_eq!(out_len, seed.len());
            assert_eq!(&out[..out_len], &seed[..]);
        }
        aws_lc_sys::EVP_PKEY_free(key);
    }
});
