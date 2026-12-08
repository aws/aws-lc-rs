// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use aws_lc_rs::encoding::{AsDer, AsRawBytes};
#[cfg(all(not(feature = "fips"), feature = "unstable"))]
use aws_lc_rs::signature::MAX_SIGNATURE_CONTEXT_LEN;
#[cfg(feature = "unstable")]
use aws_lc_rs::signature::{Ed25519KeyPair, PqdsaVerifier, ED25519};
use aws_lc_rs::signature::{
    KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaVerificationAlgorithm, UnparsedPublicKey,
    VerificationAlgorithm, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING,
};
use aws_lc_rs::{test, test_file};

macro_rules! mldsa_keygen_test {
    ($file:literal, $signing:expr) => {
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let seed = test_case.consume_bytes("SEED");
            let public = test_case.consume_bytes("PUBLIC");
            let secret = test_case.consume_bytes("SECRET");

            // Verify key construction from raw private key produces expected public key
            let key_pair_secret = PqdsaKeyPair::from_raw_private_key($signing, secret.as_slice())?;
            let public_secret = key_pair_secret.public_key();
            assert_eq!(public.as_slice(), public_secret.as_ref());

            // Verify seed-based key generation produces the same public key
            let key_pair_seed = PqdsaKeyPair::from_seed($signing, seed.as_slice())?;
            assert_eq!(public.as_slice(), key_pair_seed.public_key().as_ref());

            // Verify seed-based key generation produces the same raw private key
            let seed_raw_private = key_pair_seed.private_key().as_raw_bytes()?;
            assert_eq!(secret.as_slice(), seed_raw_private.as_ref());

            // Verify the seed is returned, and that a key pair built from the expanded key has none
            assert_eq!(seed.as_slice(), key_pair_seed.seed()?.as_ref());
            assert!(key_pair_secret.seed().is_err());

            Ok(())
        });
    };
}

macro_rules! mldsa_sigver_test {
    ($file:literal, $verification:expr) => {
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let public_key = test_case.consume_bytes("PUBLIC");
            let message = test_case.consume_bytes("MESSAGE");
            let signature = test_case.consume_bytes("SIGNATURE");
            let _context = test_case.consume_bytes("CONTEXT");
            let expected_result = test_case.consume_bool("RESULT");

            let result =
                $verification.verify_sig(public_key.as_ref(), message.as_ref(), signature.as_ref());
            if expected_result {
                assert!(result.is_ok());
            } else {
                assert!(result.is_err());
            }

            let ppk = ParsedPublicKey::new($verification, public_key.as_slice()).unwrap();
            let result = ppk.verify_sig(message.as_ref(), signature.as_ref());
            if expected_result {
                assert!(result.is_ok());
            } else {
                assert!(result.is_err());
            }
            let x509_bytes = ppk.as_der().unwrap();
            let result =
                $verification.verify_sig(x509_bytes.as_ref(), message.as_ref(), signature.as_ref());
            if expected_result {
                assert!(result.is_ok());
            } else {
                assert!(result.is_err());
            }

            // Every vector in these files has an empty context, so the family-specific
            // verifier must agree with the generic path.
            #[cfg(feature = "unstable")]
            {
                assert!(_context.is_empty(), "see mldsa_sigver_context_test");
                let verifier = PqdsaVerifier::new(&ppk).unwrap();
                assert_eq!(
                    verifier
                        .verify(message.as_ref(), signature.as_ref())
                        .is_ok(),
                    expected_result
                );
                assert_eq!(
                    verifier
                        .verify_with_context(message.as_ref(), b"", signature.as_ref())
                        .is_ok(),
                    expected_result
                );
            }

            Ok(())
        });
    };
}

// Known-answer verification of signatures made with a non-empty context by an independent
// implementation. A round trip through our own signer would still pass if the context were
// encoded incorrectly. Not run under `fips`; behavior there depends on the selected module and
// is covered separately.
#[cfg(all(not(feature = "fips"), feature = "unstable"))]
macro_rules! mldsa_sigver_context_test {
    ($file:literal, $verification:expr) => {
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let public_key = test_case.consume_bytes("PUBLIC");
            let message = test_case.consume_bytes("MESSAGE");
            let signature = test_case.consume_bytes("SIGNATURE");
            let context = test_case.consume_bytes("CONTEXT");
            let expected_result = test_case.consume_bool("RESULT");

            assert!(
                !context.is_empty(),
                "this file is for non-empty context vectors"
            );

            let ppk = ParsedPublicKey::new($verification, public_key.as_slice()).unwrap();
            let verifier = PqdsaVerifier::new(&ppk).unwrap();
            assert_eq!(verifier.algorithm(), $verification);

            assert_eq!(
                verifier
                    .verify_with_context(message.as_ref(), context.as_ref(), signature.as_ref())
                    .is_ok(),
                expected_result
            );

            // The signature must not verify without the context, nor with a different one.
            assert!(
                verifier
                    .verify(message.as_ref(), signature.as_ref())
                    .is_err(),
                "context-bound signature should not verify with an empty context"
            );
            assert!(
                ppk.verify_sig(message.as_ref(), signature.as_ref())
                    .is_err(),
                "context-bound signature should not verify through the generic path"
            );

            let mut other_context = context.clone();
            other_context[0] ^= 0x01;
            assert!(
                verifier
                    .verify_with_context(
                        message.as_ref(),
                        other_context.as_ref(),
                        signature.as_ref()
                    )
                    .is_err(),
                "context-bound signature should not verify against a modified context"
            );

            Ok(())
        });
    };
}

macro_rules! mldsa_sigver_digest_test {
    ($file:literal, $verification:expr) => {
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let public_key = test_case.consume_bytes("PUBLIC");
            let message = test_case.consume_bytes("MESSAGE");
            let signature = test_case.consume_bytes("SIGNATURE");
            let _context = test_case.consume_bytes("CONTEXT");
            let _expected_result = test_case.consume_bool("RESULT");

            // For code coverage
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, message.as_ref());
            let result =
                $verification.verify_digest_sig(public_key.as_ref(), &digest, signature.as_ref());
            assert!(result.is_err());

            let ppk = ParsedPublicKey::new($verification, public_key.as_slice()).unwrap();
            let result = ppk.verify_digest_sig(&digest, signature.as_ref());
            assert!(result.is_err());

            Ok(())
        });
    };
}

#[test]
fn mldsa_traits() {
    test::compile_time_assert_send::<PqdsaKeyPair>();
    test::compile_time_assert_sync::<PqdsaKeyPair>();
    test::compile_time_assert_clone::<PqdsaKeyPair>();
}

// A signing algorithm yields the verification algorithm for its parameter set, in `const`
// contexts too, so a verifier can be selected from a key pair alone.
#[test]
fn mldsa_signing_algorithm_verification_algorithm() {
    const VERIFYING: &PqdsaVerificationAlgorithm = ML_DSA_65_SIGNING.verification_algorithm();
    assert_eq!(*VERIFYING, ML_DSA_65);

    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        assert_eq!(signing_alg.verification_algorithm(), verify_alg);

        let kp = PqdsaKeyPair::generate(signing_alg).unwrap();
        let msg = b"verification algorithm from signing algorithm";
        let mut sig = vec![0u8; signing_alg.signature_len()];
        kp.sign(msg, &mut sig).unwrap();

        UnparsedPublicKey::new(
            kp.algorithm().verification_algorithm(),
            kp.public_key().as_ref(),
        )
        .verify(msg, &sig)
        .expect("the paired verification algorithm should verify");
    }
}

#[test]
fn mldsa_key_pair_clone() {
    const MESSAGE: &[u8] = b"hello, world";

    let key_pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
    let cloned = key_pair.clone();
    assert_eq!(key_pair.public_key().as_ref(), cloned.public_key().as_ref());
    let public_key = cloned.public_key().as_ref().to_vec();

    // The clone must remain usable after the original is dropped.
    drop(key_pair);

    let mut sig = vec![0; ML_DSA_44_SIGNING.signature_len()];
    let sig_len = cloned.sign(MESSAGE, &mut sig).unwrap();
    UnparsedPublicKey::new(&ML_DSA_44, &public_key)
        .verify(MESSAGE, &sig[..sig_len])
        .unwrap();
}

#[test]
fn mldsa_44_keygen_test() {
    mldsa_keygen_test!("data/MLDSA_44_ACVP_keyGen.txt", &ML_DSA_44_SIGNING);
}

#[test]
fn mldsa_65_keygen_test() {
    mldsa_keygen_test!("data/MLDSA_65_ACVP_keyGen.txt", &ML_DSA_65_SIGNING);
}

#[test]
fn mldsa_87_keygen_test() {
    mldsa_keygen_test!("data/MLDSA_87_ACVP_keyGen.txt", &ML_DSA_87_SIGNING);
}

#[test]
fn mldsa_44_sigver_test() {
    mldsa_sigver_test!("data/MLDSA_44_sigVer.txt", &ML_DSA_44);
}

#[test]
fn mldsa_65_sigver_test() {
    mldsa_sigver_test!("data/MLDSA_65_sigVer.txt", &ML_DSA_65);
}

#[test]
fn mldsa_87_sigver_test() {
    mldsa_sigver_test!("data/MLDSA_87_sigVer.txt", &ML_DSA_87);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_44_sigver_context_test() {
    mldsa_sigver_context_test!("data/MLDSA_44_sigVer_context.txt", &ML_DSA_44);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_65_sigver_context_test() {
    mldsa_sigver_context_test!("data/MLDSA_65_sigVer_context.txt", &ML_DSA_65);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_87_sigver_context_test() {
    mldsa_sigver_context_test!("data/MLDSA_87_sigVer_context.txt", &ML_DSA_87);
}

#[test]
// For code coverage
fn mldsa_44_sigver_digest_test() {
    mldsa_sigver_digest_test!("data/MLDSA_44_sigVer.txt", &ML_DSA_44);
}

#[test]
fn test_mldsa_seed_sign_verify() {
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let seed = [7u8; 32];
        let kp = PqdsaKeyPair::from_seed(signing_alg, &seed)
            .expect("from_seed should succeed with valid 32-byte seed");
        let msg = b"test message";
        let mut sig = vec![0u8; signing_alg.signature_len()];
        let sig_len = kp
            .sign(msg, &mut sig)
            .expect("signing with seed-derived key should succeed");
        assert_eq!(sig_len, signing_alg.signature_len());
        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, kp.public_key().as_ref());
        pk.verify(msg, &sig)
            .expect("verification of seed-derived signature should succeed");
    }
}

#[test]
fn test_mldsa_seed_wrong_size() {
    for signing_alg in [&ML_DSA_44_SIGNING, &ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING] {
        let too_short = PqdsaKeyPair::from_seed(signing_alg, &[0u8; 31]);
        assert!(
            too_short.is_err(),
            "31 bytes should be rejected as too short"
        );

        let too_long = PqdsaKeyPair::from_seed(signing_alg, &[0u8; 33]);
        assert!(too_long.is_err(), "33 bytes should be rejected as too long");

        let empty = PqdsaKeyPair::from_seed(signing_alg, &[]);
        assert!(empty.is_err(), "empty seed should be rejected");

        // Exact size (32 bytes) should succeed
        let exact = PqdsaKeyPair::from_seed(signing_alg, &[0u8; 32]);
        assert!(exact.is_ok(), "32 bytes should be accepted");
    }
}

#[test]
fn test_mldsa_seed_serialization_roundtrip() {
    for signing_alg in [&ML_DSA_44_SIGNING, &ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING] {
        let seed = [99u8; 32];
        let kp = PqdsaKeyPair::from_seed(signing_alg, &seed).unwrap();

        // PKCS#8 round-trip
        let pkcs8 = kp.to_pkcs8v1().expect("to_pkcs8v1 should succeed");
        let kp_pkcs8 = PqdsaKeyPair::from_pkcs8(signing_alg, pkcs8.as_ref())
            .expect("from_pkcs8 should reconstruct the key");
        assert_eq!(
            kp.public_key().as_ref(),
            kp_pkcs8.public_key().as_ref(),
            "PKCS#8 round-trip should preserve public key"
        );

        // Raw private key round-trip
        let raw = kp
            .private_key()
            .as_raw_bytes()
            .expect("as_raw_bytes should succeed");
        let kp_raw = PqdsaKeyPair::from_raw_private_key(signing_alg, raw.as_ref())
            .expect("from_raw_private_key should reconstruct the key");
        assert_eq!(
            kp.public_key().as_ref(),
            kp_raw.public_key().as_ref(),
            "raw private key round-trip should preserve public key"
        );

        // Stability: re-exported bytes should be identical
        let raw2 = kp_raw
            .private_key()
            .as_raw_bytes()
            .expect("re-export should succeed");
        assert_eq!(
            raw.as_ref(),
            raw2.as_ref(),
            "raw private key bytes should be stable across round-trips"
        );
    }
}

#[test]
fn test_mldsa_seed_different_seeds_different_keys() {
    for signing_alg in [&ML_DSA_44_SIGNING, &ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING] {
        let kp1 = PqdsaKeyPair::from_seed(signing_alg, &[1u8; 32]).unwrap();
        let kp2 = PqdsaKeyPair::from_seed(signing_alg, &[2u8; 32]).unwrap();
        assert_ne!(
            kp1.public_key().as_ref(),
            kp2.public_key().as_ref(),
            "different seeds should produce different public keys"
        );
    }
}

#[test]
fn test_mldsa_seed_zeroed_bytes() {
    // Test behavior when constructing from an all-zeros seed.
    // ML-DSA should accept any 32-byte seed and produce a valid, functional key pair.
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let zeroed_seed = [0u8; 32];

        // Constructing a key from zeroed seed should succeed
        let kp = PqdsaKeyPair::from_seed(signing_alg, &zeroed_seed);
        assert!(
            kp.is_ok(),
            "from_seed should accept zeroed bytes of correct size"
        );
        let kp = kp.unwrap();

        // Key should be functional: sign and verify
        let msg = b"zeroed seed test";
        let mut sig = vec![0u8; signing_alg.signature_len()];
        let sig_len = kp
            .sign(msg, &mut sig)
            .expect("signing with zeroed-seed key should succeed");
        assert_eq!(sig_len, signing_alg.signature_len());

        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(verify_alg, kp.public_key().as_ref());
        pk.verify(msg, &sig)
            .expect("verification with zeroed-seed key should succeed");

        // Determinism: same zeroed seed should produce the same key
        let kp2 = PqdsaKeyPair::from_seed(signing_alg, &zeroed_seed).unwrap();
        assert_eq!(
            kp.public_key().as_ref(),
            kp2.public_key().as_ref(),
            "same seed should always produce the same key"
        );
    }
}

#[test]
fn test_mldsa_seed_functional_equivalence() {
    // Verify that a seed-generated key and a key reconstructed from its
    // exported private bytes both produce verifiable signatures.
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let seed = [123u8; 32];
        let original =
            PqdsaKeyPair::from_seed(signing_alg, &seed).expect("from_seed should succeed");

        // Export and reconstruct via raw private key
        let raw = original
            .private_key()
            .as_raw_bytes()
            .expect("as_raw_bytes should succeed");
        let reconstructed = PqdsaKeyPair::from_raw_private_key(signing_alg, raw.as_ref())
            .expect("from_raw_private_key should reconstruct the key");

        // Verify public keys match
        assert_eq!(
            original.public_key().as_ref(),
            reconstructed.public_key().as_ref(),
            "reconstructed key should have the same public key"
        );

        let msg = b"equivalence test";

        // Both keys should produce verifiable signatures
        let mut sig_original = vec![0u8; signing_alg.signature_len()];
        original
            .sign(msg, &mut sig_original)
            .expect("signing with original key should succeed");

        let mut sig_reconstructed = vec![0u8; signing_alg.signature_len()];
        reconstructed
            .sign(msg, &mut sig_reconstructed)
            .expect("signing with reconstructed key should succeed");

        let pk = aws_lc_rs::signature::UnparsedPublicKey::new(
            verify_alg,
            original.public_key().as_ref(),
        );
        pk.verify(msg, &sig_original)
            .expect("original signature should verify");
        pk.verify(msg, &sig_reconstructed)
            .expect("reconstructed signature should verify");
    }
}

// The bundled FIPS module does not support non-empty contexts; see
// `test_mldsa_context_string_under_fips`.
#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn test_mldsa_context_string() {
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let kp = PqdsaKeyPair::generate(signing_alg).unwrap();
        let msg = b"context string test message";
        let ctx = b"my-application-context";
        let mut sig = vec![0u8; signing_alg.signature_len()];

        let ppk = ParsedPublicKey::new(verify_alg, kp.public_key().as_ref()).unwrap();
        let verifier = PqdsaVerifier::new(&ppk).unwrap();

        // Sign with a context, verify with the same context.
        let sig_len = kp.sign_with_context(msg, ctx, &mut sig).unwrap();
        assert_eq!(sig_len, signing_alg.signature_len());
        verifier
            .verify_with_context(msg, ctx, &sig)
            .expect("same context should verify");

        // A verifier built straight from the key pair agrees with one built from parsed bytes.
        PqdsaVerifier::from(&kp)
            .verify_with_context(msg, ctx, &sig)
            .expect("a verifier built from the key pair should verify");

        assert!(
            verifier.verify_with_context(msg, b"wrong", &sig).is_err(),
            "wrong context should fail"
        );

        // Without the context, the signature fails through the verifier and the generic paths.
        assert!(
            verifier.verify(msg, &sig).is_err(),
            "no context should fail for a context-signed signature"
        );
        assert!(
            ppk.verify_sig(msg, &sig).is_err(),
            "ParsedPublicKey::verify_sig should fail for a context-signed signature"
        );
        assert!(
            UnparsedPublicKey::new(verify_alg, kp.public_key().as_ref())
                .verify(msg, &sig)
                .is_err(),
            "UnparsedPublicKey::verify should fail for a context-signed signature"
        );

        // An explicitly empty context is equivalent to `sign` / `verify_sig`.
        let mut sig_empty = vec![0u8; signing_alg.signature_len()];
        kp.sign_with_context(msg, b"", &mut sig_empty).unwrap();
        ppk.verify_sig(msg, &sig_empty)
            .expect("empty context should match sign()");
        verifier
            .verify(msg, &sig_empty)
            .expect("empty context should match verify()");

        let mut sig_plain = vec![0u8; signing_alg.signature_len()];
        kp.sign(msg, &mut sig_plain).unwrap();
        verifier
            .verify_with_context(msg, b"", &sig_plain)
            .expect("sign() output should verify with an empty context");

        // A maximum-length context is accepted; one byte more is rejected.
        let max_ctx = [0x42u8; MAX_SIGNATURE_CONTEXT_LEN];
        kp.sign_with_context(msg, &max_ctx, &mut sig)
            .expect("maximum-length context should be accepted");
        verifier
            .verify_with_context(msg, &max_ctx, &sig)
            .expect("maximum-length context should verify");

        let long_ctx = [0x41u8; MAX_SIGNATURE_CONTEXT_LEN + 1];
        assert!(
            kp.sign_with_context(msg, &long_ctx, &mut sig).is_err(),
            "over-long context should be rejected when signing"
        );
        assert!(
            verifier.verify_with_context(msg, &long_ctx, &sig).is_err(),
            "over-long context should be rejected when verifying"
        );
    }
}

// Non-empty context support depends on the selected FIPS module. The bundled FIPS 4 module
// rejects non-empty contexts; FIPS 5 and later support them. If the module version is unknown,
// exercise whichever behavior the module provides.
#[cfg(all(feature = "fips", feature = "unstable"))]
#[test]
fn test_mldsa_context_string_under_fips() {
    let signing_alg = &ML_DSA_44_SIGNING;
    let kp = PqdsaKeyPair::generate(signing_alg).unwrap();
    let msg = b"context string test message";
    let ctx = b"my-application-context";

    // An empty context remains equivalent to plain signing and verification.
    let mut empty_sig = vec![0u8; signing_alg.signature_len()];
    let sig_len = kp
        .sign_with_context(msg, b"", &mut empty_sig)
        .expect("an empty context should sign under fips");
    assert_eq!(sig_len, signing_alg.signature_len());

    let ppk = ParsedPublicKey::new(&ML_DSA_44, kp.public_key().as_ref()).unwrap();
    let verifier = PqdsaVerifier::new(&ppk).unwrap();
    verifier
        .verify(msg, &empty_sig)
        .expect("an empty context should verify under fips");
    verifier
        .verify_with_context(msg, b"", &empty_sig)
        .expect("an explicitly empty context should verify under fips");

    let mut context_sig = vec![0u8; signing_alg.signature_len()];
    let context_result = kp.sign_with_context(msg, ctx, &mut context_sig);
    let supports_context = context_result.is_ok();
    match aws_lc_rs::fips_version() {
        Some(4) => assert!(
            !supports_context,
            "the FIPS 4 module should reject non-empty contexts"
        ),
        Some(version) if version >= 5 => assert!(
            supports_context,
            "FIPS {version} should support non-empty contexts"
        ),
        _ => {}
    }

    if supports_context {
        let sig_len = context_result.expect("a supported context should sign under fips");
        assert_eq!(sig_len, signing_alg.signature_len());
        verifier
            .verify_with_context(msg, ctx, &context_sig)
            .expect("a supported context should verify under fips");
        assert!(
            verifier
                .verify_with_context(msg, b"wrong", &context_sig)
                .is_err(),
            "a different context should fail under fips"
        );
    } else {
        context_result.expect_err("an unsupported context should fail to sign under fips");
        assert!(
            verifier.verify_with_context(msg, ctx, &empty_sig).is_err(),
            "an unsupported context should fail to verify under fips"
        );
    }
}

// A verifier cannot be built for a key outside the post-quantum signature family.
#[cfg(feature = "unstable")]
#[test]
fn test_pqdsa_verifier_rejects_non_pqdsa_key() {
    let kp = Ed25519KeyPair::generate().unwrap();
    let ppk = ParsedPublicKey::new(&ED25519, kp.public_key().as_ref()).unwrap();

    let err = PqdsaVerifier::new(&ppk).expect_err("Ed25519 is not a PQDSA key");
    assert_eq!(err.description_(), "WrongAlgorithm");
    assert!(PqdsaVerifier::try_from(&ppk).is_err());

    // The generic paths still work for that key; only the family-specific handle is refused.
    let msg = b"not a post-quantum key";
    let sig = kp.sign(msg);
    ppk.verify_sig(msg, sig.as_ref())
        .expect("Ed25519 verification should still work");
}

// The verifier holds its own reference to the parsed key.
#[cfg(feature = "unstable")]
#[test]
fn test_pqdsa_verifier_outlives_parsed_public_key() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PqdsaVerifier>();

    let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let msg = b"after drop";
    let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    kp.sign(msg, &mut sig).unwrap();

    let verifier = {
        let ppk = ParsedPublicKey::new(&ML_DSA_65, kp.public_key().as_ref()).unwrap();
        PqdsaVerifier::new(&ppk).unwrap()
    };
    verifier.verify(msg, &sig).expect("verify after drop");
    assert!(format!("{verifier:?}").contains("PqdsaVerifier"));
}

// A verifier can be built straight from a key pair, however that key pair was constructed, and
// holds its own reference to the key.
#[cfg(feature = "unstable")]
#[test]
fn test_pqdsa_verifier_from_key_pair() {
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let generated = PqdsaKeyPair::generate(signing_alg).unwrap();
        let raw = generated.private_key().as_raw_bytes().unwrap();
        let from_raw = PqdsaKeyPair::from_raw_private_key(signing_alg, raw.as_ref()).unwrap();

        for kp in [generated, from_raw] {
            let msg = b"verifier from key pair";
            let mut sig = vec![0u8; signing_alg.signature_len()];
            kp.sign(msg, &mut sig).unwrap();

            let verifier = PqdsaVerifier::from(&kp);
            assert_eq!(verifier.algorithm(), verify_alg);
            drop(kp);

            verifier
                .verify(msg, &sig)
                .expect("verify after the key pair is dropped");
            assert!(
                verifier.verify(b"another message", &sig).is_err(),
                "a different message should not verify"
            );
        }
    }
}

// A verifier built from an X.509 SubjectPublicKeyInfo behaves the same as one built from raw
// public key bytes.
#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn test_pqdsa_verifier_accepts_x509_public_key() {
    for (signing_alg, verify_alg) in [
        (&ML_DSA_44_SIGNING, &ML_DSA_44),
        (&ML_DSA_65_SIGNING, &ML_DSA_65),
        (&ML_DSA_87_SIGNING, &ML_DSA_87),
    ] {
        let kp = PqdsaKeyPair::generate(signing_alg).unwrap();
        let msg = b"x509 encoded key";
        let ctx = b"context";
        let mut sig = vec![0u8; signing_alg.signature_len()];
        kp.sign_with_context(msg, ctx, &mut sig).unwrap();

        let raw = ParsedPublicKey::new(verify_alg, kp.public_key().as_ref()).unwrap();
        let x509 = raw.as_der().unwrap();
        let parsed_x509 = ParsedPublicKey::new(verify_alg, x509.as_ref()).unwrap();

        PqdsaVerifier::new(&parsed_x509)
            .unwrap()
            .verify_with_context(msg, ctx, &sig)
            .expect("x509-parsed key should verify with context");
    }
}
