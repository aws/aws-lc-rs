// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use crate::aws_lc::{AES_set_decrypt_key, AES_set_encrypt_key, OPENSSL_cleanse, AES_KEY};
#[cfg(feature = "legacy-des")]
use crate::aws_lc::{
    DES_cblock, DES_is_weak_key, DES_key_schedule, DES_set_key_unchecked, DES_set_odd_parity,
};
use crate::cipher::block::Block;
use crate::cipher::chacha::ChaCha20Key;
#[cfg(feature = "legacy-des")]
use crate::cipher::des::{DesKey, DES_EDE3_KEY_LEN, DES_EDE_KEY_LEN, DES_KEY_LEN};
use crate::cipher::{AES_128_KEY_LEN, AES_192_KEY_LEN, AES_256_KEY_LEN};
#[cfg(feature = "legacy-des")]
use crate::constant_time;
use crate::error::{KeyRejected, Unspecified};
use core::ffi::c_uint;
use core::mem::{size_of, MaybeUninit};
use core::ptr::copy_nonoverlapping;
#[cfg(feature = "legacy-des")]
use zeroize::{Zeroize, Zeroizing};

pub(crate) enum SymmetricCipherKey {
    Aes128 {
        key: AesKey,
    },
    Aes192 {
        key: AesKey,
    },
    Aes256 {
        key: AesKey,
    },
    ChaCha20 {
        raw_key: ChaCha20Key,
    },
    #[cfg(feature = "legacy-des")]
    Des {
        key: DesKey,
    },
    #[cfg(feature = "legacy-des")]
    DesEde {
        key: DesKey,
    },
    #[cfg(feature = "legacy-des")]
    DesEde3 {
        key: DesKey,
    },
}

unsafe impl Send for SymmetricCipherKey {}

// The AES_KEY value is only used as a `*const AES_KEY` in calls to `AES_encrypt`.
unsafe impl Sync for SymmetricCipherKey {}

impl Drop for SymmetricCipherKey {
    fn drop(&mut self) {
        // AesKey and ChaCha20Key implement Drop separately.
        match self {
            SymmetricCipherKey::Aes128 { .. }
            | SymmetricCipherKey::Aes192 { .. }
            | SymmetricCipherKey::Aes256 { .. }
            | SymmetricCipherKey::ChaCha20 { .. } => {}
            #[cfg(feature = "legacy-des")]
            SymmetricCipherKey::Des { key }
            | SymmetricCipherKey::DesEde { key }
            | SymmetricCipherKey::DesEde3 { key } => unsafe {
                let key_bytes: &mut [u8; size_of::<DesKey>()] = (key as *mut DesKey)
                    .cast::<[u8; size_of::<DesKey>()]>()
                    .as_mut()
                    .unwrap();
                key_bytes.zeroize();
            },
        }
    }
}

/// The encryption and decryption key schedules of an AES key.
///
/// The schedules are expanded in place in a heap allocation, so moving the key does not leave
/// copies of them behind, and they are wiped when dropped.
pub(crate) struct AesKey(Box<AesKeySchedules>);

#[derive(Default)]
struct AesKeySchedules {
    enc_key: AES_KEY,
    dec_key: AES_KEY,
}

impl AesKey {
    fn new(key_bytes: &[u8]) -> Result<Self, Unspecified> {
        // AWS-LC writes only the round keys that the key size needs, so for a 128- or 192-bit key
        // part of each `AES_KEY` would be left uninitialized. Start from the all-zero
        // `AES_KEY::default()` so that the schedules are fully initialized `AES_KEY` values.
        let mut key = Self(Box::default());
        let schedules = &mut *key.0;
        #[allow(clippy::cast_possible_truncation)]
        let bits = (key_bytes.len() * 8) as c_uint;
        if 0 != unsafe { AES_set_encrypt_key(key_bytes.as_ptr(), bits, &mut schedules.enc_key) } {
            return Err(Unspecified);
        }
        if 0 != unsafe { AES_set_decrypt_key(key_bytes.as_ptr(), bits, &mut schedules.dec_key) } {
            return Err(Unspecified);
        }
        Ok(key)
    }

    #[inline]
    pub(crate) fn enc_key(&self) -> &AES_KEY {
        &self.0.enc_key
    }

    #[inline]
    pub(crate) fn dec_key(&self) -> &AES_KEY {
        &self.0.dec_key
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        let schedules: *mut AesKeySchedules = &mut *self.0;
        unsafe { OPENSSL_cleanse(schedules.cast(), size_of::<AesKeySchedules>()) };
    }
}

impl SymmetricCipherKey {
    pub(crate) fn aes128(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != AES_128_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        Ok(SymmetricCipherKey::Aes128 {
            key: AesKey::new(key_bytes)?,
        })
    }

    pub(crate) fn aes192(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != AES_192_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        Ok(SymmetricCipherKey::Aes192 {
            key: AesKey::new(key_bytes)?,
        })
    }

    pub(crate) fn aes256(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != AES_256_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        Ok(SymmetricCipherKey::Aes256 {
            key: AesKey::new(key_bytes)?,
        })
    }

    pub(crate) fn chacha20(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != 32 {
            return Err(KeyRejected::unspecified());
        }
        let mut kb = MaybeUninit::<[u8; 32]>::uninit();
        unsafe {
            copy_nonoverlapping(key_bytes.as_ptr(), kb.as_mut_ptr().cast(), 32);
            Ok(SymmetricCipherKey::ChaCha20 {
                raw_key: ChaCha20Key(kb.assume_init()),
            })
        }
    }

    /// Computes the single DES key schedule, stored as `[ks, zeroed, zeroed]`
    /// (only slot 0 is used).
    ///
    /// Key strength is not checked here, so that existing ciphertexts remain
    /// decryptable. Encryption constructors check it separately via
    /// [`UnboundCipherKey::validate_key_material`].
    #[cfg(feature = "legacy-des")]
    pub(crate) fn des(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != DES_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        let key: &[u8; 8] = key_bytes.try_into().expect("length already checked");
        let ks = Self::des_key_schedule(key);
        let zero = MaybeUninit::<DES_key_schedule>::zeroed();
        Ok(SymmetricCipherKey::Des {
            key: DesKey(unsafe { [ks, zero.assume_init(), zero.assume_init()] }),
        })
    }

    /// Computes the 2TDEA key schedules, stored as `[ks1, ks2, ks1]`
    /// (K3 = K1 for 2TDEA).
    ///
    /// Key strength is not checked here; see [`SymmetricCipherKey::des`].
    #[cfg(feature = "legacy-des")]
    pub(crate) fn des_ede(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != DES_EDE_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        // `as_chunks` is only stable since Rust 1.88.0, so use explicit slicing
        // instead to stay within the crate's MSRV.
        let first_key: &[u8; 8] = key_bytes[0..8].try_into().expect("length already checked");
        let second_key: &[u8; 8] = key_bytes[8..16].try_into().expect("length already checked");

        // 2TDEA is defined as E_K1(D_K2(E_K1(.))), so K3 is always a copy of
        // K1. `DES_key_schedule` is `Copy`, so we only need to run the key
        // schedule for K1 once.
        let ks1 = Self::des_key_schedule(first_key);
        let ks2 = Self::des_key_schedule(second_key);
        Ok(SymmetricCipherKey::DesEde {
            key: DesKey([ks1, ks2, ks1]),
        })
    }

    /// Computes the 3TDEA key schedules.
    ///
    /// Key strength is not checked here; see [`SymmetricCipherKey::des`].
    #[cfg(feature = "legacy-des")]
    pub(crate) fn des_ede3(key_bytes: &[u8]) -> Result<Self, KeyRejected> {
        if key_bytes.len() != DES_EDE3_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        // `as_chunks` is only stable since Rust 1.88.0, so use explicit slicing
        // instead to stay within the crate's MSRV.
        let first_key: &[u8; 8] = key_bytes[0..8].try_into().expect("length already checked");
        let second_key: &[u8; 8] = key_bytes[8..16].try_into().expect("length already checked");
        let third_key: &[u8; 8] = key_bytes[16..24]
            .try_into()
            .expect("length already checked");
        Ok(SymmetricCipherKey::DesEde3 {
            key: DesKey([
                Self::des_key_schedule(first_key),
                Self::des_key_schedule(second_key),
                Self::des_key_schedule(third_key),
            ]),
        })
    }

    #[cfg(feature = "legacy-des")]
    fn des_key_schedule(key_bytes: &[u8; 8]) -> DES_key_schedule {
        let mut ks = MaybeUninit::<DES_key_schedule>::uninit();
        // SAFETY: `key_bytes` matches DES_cblock's size and alignment (one), and
        // DES_set_key_unchecked always initializes the schedule.
        unsafe { DES_set_key_unchecked(key_bytes.as_ptr().cast::<DES_cblock>(), ks.as_mut_ptr()) };
        unsafe { ks.assume_init() }
    }

    /// Rejects single DES key material that is weak or semi-weak, ignoring
    /// parity bits.
    #[cfg(feature = "legacy-des")]
    pub(crate) fn validate_des(key_bytes: &[u8]) -> Result<(), KeyRejected> {
        if key_bytes.len() != DES_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        let key = Self::des_key_with_odd_parity::<DES_KEY_LEN>(key_bytes);
        Self::reject_weak_des_subkeys(&key[..])
    }

    /// Rejects 2TDEA key material containing a weak or semi-weak subkey, or
    /// with K1 == K2, ignoring parity bits.
    #[cfg(feature = "legacy-des")]
    pub(crate) fn validate_des_ede(key_bytes: &[u8]) -> Result<(), KeyRejected> {
        if key_bytes.len() != DES_EDE_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        let key = Self::des_key_with_odd_parity::<DES_EDE_KEY_LEN>(key_bytes);

        // SP 800-67 §3.1 requires K1 != K2 for 2-Key TDEA; if they are equal
        // the cipher degenerates to single-DES (56-bit effective security).
        if constant_time::verify_slices_are_equal(&key[0..8], &key[8..16]).is_ok() {
            return Err(KeyRejected::inconsistent_components());
        }
        Self::reject_weak_des_subkeys(&key[..])
    }

    /// Rejects 3TDEA key material containing a weak or semi-weak subkey, or
    /// with any two subkeys equal, ignoring parity bits.
    #[cfg(feature = "legacy-des")]
    pub(crate) fn validate_des_ede3(key_bytes: &[u8]) -> Result<(), KeyRejected> {
        if key_bytes.len() != DES_EDE3_KEY_LEN {
            return Err(KeyRejected::unspecified());
        }
        let key = Self::des_key_with_odd_parity::<DES_EDE3_KEY_LEN>(key_bytes);
        let (first_key, second_key, third_key) = (&key[0..8], &key[8..16], &key[16..24]);

        // SP 800-67 §2 (Keying Option 1) requires K1, K2 and K3 to be
        // pairwise independent. We enforce that all three subkeys are distinct
        // so the cipher cannot degenerate to single-DES (K1==K2 or K2==K3)
        // or to 2TDEA (K1==K3). Callers who want 2TDEA must use
        // `DES_EDE_FOR_LEGACY_USE_ONLY` with a 16-byte key instead of
        // encoding 2TDEA as a 24-byte 3TDEA key.
        let mut any_equal: u8 = 0;
        for (a, b) in [
            (first_key, second_key),
            (second_key, third_key),
            (first_key, third_key),
        ] {
            any_equal |= u8::from(constant_time::verify_slices_are_equal(a, b).is_ok());
            any_equal = core::hint::black_box(any_equal);
        }
        if any_equal != 0 {
            return Err(KeyRejected::inconsistent_components());
        }
        Self::reject_weak_des_subkeys(&key[..])
    }

    #[cfg(feature = "legacy-des")]
    fn reject_weak_des_subkeys(key_bytes: &[u8]) -> Result<(), KeyRejected> {
        let mut any_weak = 0;
        for subkey in key_bytes.chunks_exact(DES_KEY_LEN) {
            // SAFETY: Each chunk is eight bytes, matching DES_cblock's size and
            // alignment (one).
            any_weak |= unsafe { DES_is_weak_key(subkey.as_ptr().cast::<DES_cblock>()) };
        }
        if any_weak != 0 {
            return Err(KeyRejected::unspecified());
        }
        Ok(())
    }

    #[cfg(feature = "legacy-des")]
    fn des_key_with_odd_parity<const N: usize>(key_bytes: &[u8]) -> Zeroizing<[u8; N]> {
        let mut key = Zeroizing::new([0u8; N]);
        key.copy_from_slice(key_bytes);
        // DES ignores parity bits, but AWS-LC's weak-key table uses odd parity.
        // Canonicalize before weak-key and subkey-equality checks.
        debug_assert_eq!(N % DES_KEY_LEN, 0);
        for subkey in key.chunks_exact_mut(DES_KEY_LEN) {
            // SAFETY: Each chunk is an exclusively borrowed eight-byte buffer,
            // matching DES_cblock's size and alignment (one).
            unsafe { DES_set_odd_parity(subkey.as_mut_ptr().cast::<DES_cblock>()) };
        }
        key
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn encrypt_block(&self, block: Block) -> Block {
        match self {
            SymmetricCipherKey::Aes128 { key }
            | SymmetricCipherKey::Aes192 { key }
            | SymmetricCipherKey::Aes256 { key } => super::aes::encrypt_block(key.enc_key(), block),
            SymmetricCipherKey::ChaCha20 { .. } => {
                panic!("Unsupported algorithm!")
            }
            #[cfg(feature = "legacy-des")]
            SymmetricCipherKey::Des { .. }
            | SymmetricCipherKey::DesEde { .. }
            | SymmetricCipherKey::DesEde3 { .. } => {
                panic!("Unsupported algorithm!")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cipher::block::{Block, BLOCK_LEN};
    use crate::cipher::key::{AesKey, SymmetricCipherKey};
    use crate::test::from_hex;

    #[test]
    #[cfg(feature = "legacy-des")]
    fn test_des_key_odd_parity() {
        for byte in 0..=u8::MAX {
            let key = SymmetricCipherKey::des_key_with_odd_parity::<8>(&[byte; 8]);
            for normalized in key.iter() {
                assert_eq!(normalized & 0xfe, byte & 0xfe);
                assert_eq!(normalized.count_ones() % 2, 1);
            }
        }
    }

    #[test]
    fn test_encrypt_block_aes_128() {
        let key = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let input = from_hex("00112233445566778899aabbccddeeff").unwrap();
        let expected_result = from_hex("69c4e0d86a7b0430d8cdb78070b4c55a").unwrap();
        let input_block: [u8; BLOCK_LEN] = <[u8; BLOCK_LEN]>::try_from(input).unwrap();

        let aes128 = SymmetricCipherKey::aes128(key.as_slice()).unwrap();
        let result = aes128.encrypt_block(Block::from(input_block));

        assert_eq!(expected_result.as_slice(), result.as_ref());
    }

    #[test]
    fn test_encrypt_block_aes_192() {
        let key = from_hex("000102030405060708090a0b0c0d0e0f1011121314151617").unwrap();
        let input = from_hex("00112233445566778899aabbccddeeff").unwrap();
        let expected_result = from_hex("dda97ca4864cdfe06eaf70a0ec0d7191").unwrap();
        let input_block: [u8; BLOCK_LEN] = <[u8; BLOCK_LEN]>::try_from(input).unwrap();

        let aes192 = SymmetricCipherKey::aes192(key.as_slice()).unwrap();
        let result = aes192.encrypt_block(Block::from(input_block));

        assert_eq!(expected_result.as_slice(), result.as_ref());
    }

    #[test]
    fn test_encrypt_block_aes_256() {
        let key =
            from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap();
        let input = from_hex("00112233445566778899aabbccddeeff").unwrap();
        let expected_result = from_hex("8ea2b7ca516745bfeafc49904b496089").unwrap();
        let input_block: [u8; BLOCK_LEN] = <[u8; BLOCK_LEN]>::try_from(input).unwrap();

        let aes128 = SymmetricCipherKey::aes256(key.as_slice()).unwrap();
        let result = aes128.encrypt_block(Block::from(input_block));

        assert_eq!(expected_result.as_slice(), result.as_ref());
    }

    // Every byte of an `AesKey`'s schedules must be initialized, including the round keys that a
    // 128- or 192-bit key does not use, so comparing whole schedules is deterministic (and is not
    // reported by MSan).
    #[test]
    fn aes_key_schedules_are_fully_initialized() {
        for key_len in [16u8, 24, 32] {
            let key_bytes: Vec<u8> = (0..key_len).collect();
            let a = AesKey::new(&key_bytes).unwrap();
            let b = AesKey::new(&key_bytes).unwrap();
            assert_eq!(a.enc_key(), b.enc_key(), "{key_len}-byte key");
            assert_eq!(a.dec_key(), b.dec_key(), "{key_len}-byte key");
        }
    }
}
