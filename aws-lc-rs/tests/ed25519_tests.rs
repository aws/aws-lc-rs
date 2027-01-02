// Copyright 2015-2017 Brian Smith.
// SPDX-License-Identifier: ISC
// Modifications copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use aws_lc_rs::encoding::{AsBigEndian, AsDer, Curve25519SeedBin};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, Ed25519phVerificationAlgorithm, Ed25519phVerifier, EdDSAParameters,
    KeyPair, ParsedPublicKey, UnparsedPublicKey, VerificationAlgorithm, ED25519, ED25519PH,
    MAX_SIGNATURE_CONTEXT_LEN,
};
use aws_lc_rs::{digest, error, test, test_file};

#[test]
fn test_ed25519_traits() {
    test::compile_time_assert_send::<Ed25519KeyPair>();
    test::compile_time_assert_sync::<Ed25519KeyPair>();
    test::compile_time_assert_clone::<Ed25519KeyPair>();

    test::compile_time_assert_eq::<EdDSAParameters>();
    // `EdDSAParameters` carries no state, so all values are equal.
    assert_eq!(&ED25519, &ED25519);
}

#[test]
fn test_ed25519_key_pair_clone() {
    const MESSAGE: &[u8] = b"hello, world";

    let key_pair = Ed25519KeyPair::generate().unwrap();
    let cloned = key_pair.clone();
    assert_eq!(key_pair.public_key().as_ref(), cloned.public_key().as_ref());
    let public_key = cloned.public_key().as_ref().to_vec();

    // The clone must remain usable after the original is dropped.
    drop(key_pair);

    let sig = cloned.sign(MESSAGE);
    signature::UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(MESSAGE, sig.as_ref())
        .unwrap();
}

/// Test vectors from `BoringSSL`.
#[test]
fn test_signature_ed25519() {
    test::run(
        test_file!("data/ed25519_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");
            let seed = test_case.consume_bytes("SEED");
            assert_eq!(32, seed.len());

            let public_key = test_case.consume_bytes("PUB");
            assert_eq!(32, public_key.len());

            let msg = test_case.consume_bytes("MESSAGE");

            let expected_sig = test_case.consume_bytes("SIG");

            let key_pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
            let actual_sig = key_pair.try_sign(&msg)?;
            assert_eq!(&expected_sig[..], actual_sig.as_ref());

            let key_pair = Ed25519KeyPair::from_seed_and_public_key(&seed, &public_key).unwrap();
            let actual_sig = key_pair.sign(&msg);
            assert_eq!(&expected_sig[..], actual_sig.as_ref());

            // Test Signature verification.
            test_signature_verification(&public_key, &msg, &expected_sig, Ok(()));

            let mut tampered_sig = expected_sig;
            tampered_sig[0] ^= 1;

            test_signature_verification(&public_key, &msg, &tampered_sig, Err(error::Unspecified));

            Ok(())
        },
    );
}

/// Test vectors from `BoringSSL`.
#[test]
fn test_signature_ed25519_verify() {
    test::run(
        test_file!("data/ed25519_verify_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");

            let public_key = test_case.consume_bytes("PUB");
            let msg = test_case.consume_bytes("MESSAGE");
            let sig = test_case.consume_bytes("SIG");
            let expected_result = match test_case.consume_string("Result").as_str() {
                "P" => Ok(()),
                "F" => Err(error::Unspecified),
                s => panic!("{s:?} is not a valid result"),
            };
            test_signature_verification(&public_key, &msg, &sig, expected_result);
            Ok(())
        },
    );
}

#[test]
// For code coverage
fn test_signature_ed25519_digest_verify() {
    test::run(
        test_file!("data/ed25519_verify_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");

            let public_key = test_case.consume_bytes("PUB");
            let msg = test_case.consume_bytes("MESSAGE");
            let sig = test_case.consume_bytes("SIG");
            let _result = test_case.consume_string("Result");
            let expected_result = Err(error::Unspecified);
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &msg);
            assert_eq!(
                expected_result,
                signature::UnparsedPublicKey::new(&ED25519, public_key.as_slice())
                    .verify_digest(&digest, &sig)
            );
            let ppk = ParsedPublicKey::new(&ED25519, public_key).unwrap();
            assert_eq!(expected_result, ppk.verify_digest_sig(&digest, &sig));
            Ok(())
        },
    );
}
fn test_signature_verification(
    public_key: &[u8],
    msg: &[u8],
    sig: &[u8],
    expected_result: Result<(), error::Unspecified>,
) {
    let upk = signature::UnparsedPublicKey::new(&ED25519, public_key);
    assert_eq!(public_key, upk.as_ref());
    assert_eq!(expected_result, upk.verify(msg, sig));
    let ppk = ParsedPublicKey::new(&ED25519, public_key).unwrap();
    assert_eq!(public_key, ppk.as_ref());
    assert_eq!(expected_result, ppk.verify_sig(msg, sig));
}

#[test]
fn test_ed25519_from_seed_and_public_key_misuse() {
    const PRIVATE_KEY: &[u8] = include_bytes!("data/ed25519_test_private_key.bin");
    const PUBLIC_KEY: &[u8] = include_bytes!("data/ed25519_test_public_key.bin");

    assert!(Ed25519KeyPair::from_seed_and_public_key(PRIVATE_KEY, PUBLIC_KEY).is_ok());

    // Truncated private key.
    assert!(Ed25519KeyPair::from_seed_and_public_key(&PRIVATE_KEY[..31], PUBLIC_KEY).is_err());

    // Truncated public key.
    assert!(Ed25519KeyPair::from_seed_and_public_key(PRIVATE_KEY, &PUBLIC_KEY[..31]).is_err());

    // Swapped public and private key.
    assert!(Ed25519KeyPair::from_seed_and_public_key(PUBLIC_KEY, PRIVATE_KEY).is_err());

    // From a private seed
    assert!(Ed25519KeyPair::from_seed_unchecked(PRIVATE_KEY).is_ok());

    // From a truncated private seed
    assert!(Ed25519KeyPair::from_seed_unchecked(PRIVATE_KEY).is_ok());
}

#[test]
fn test_ed25519_from_pkcs8() {
    fn check_result(
        input: &Vec<u8>,
        result: Result<Ed25519KeyPair, error::KeyRejected>,
        error: Option<String>,
    ) {
        match (result, error) {
            (Ok(_), None) => (),
            (Err(e), None) => panic!(
                "Failed with error \"{}\", but expected to succeed: \"{}\"",
                e,
                test::to_hex(input)
            ),
            (Ok(_), Some(e)) => panic!(
                "Succeeded, but expected error \"{}\": {}",
                e,
                test::to_hex(input)
            ),
            (Err(actual), Some(expected)) => {
                assert_eq!(
                    actual.description_(),
                    expected,
                    "Input: {}",
                    test::to_hex(input)
                );
            }
        }
    }

    // Just test that we can parse the input.
    test::run(
        test_file!("data/ed25519_from_pkcs8_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");
            let input = test_case.consume_bytes("Input");
            let error = test_case.consume_optional_string("Error");

            check_result(&input, Ed25519KeyPair::from_pkcs8(&input), error);

            Ok(())
        },
    );

    // Just test that we can parse the input.
    test::run(
        test_file!("data/ed25519_from_pkcs8_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");
            let input = test_case.consume_bytes("Input");
            let error = test_case.consume_optional_string("Error");

            check_result(
                &input,
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(&input),
                error,
            );

            Ok(())
        },
    );
}

#[test]
fn ed25519_test_public_key_coverage() {
    const PRIVATE_KEY: &[u8] = include_bytes!("data/ed25519_test_private_key.p8");
    const PUBLIC_KEY: &[u8] = include_bytes!("data/ed25519_test_public_key.der");
    const PUBLIC_KEY_DEBUG: &str =
        "PublicKey(\"0590d26d769c711c3d8cbffc41f5b4665d63feb3d17765c3b630d50bf5c188fb\")";

    let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(PRIVATE_KEY).unwrap();
    let message = b"Hello world!";
    let sig = key_pair.sign(message);

    let public_key = key_pair.public_key();
    let public_key_raw_bytes = public_key.as_ref();
    let parsed_public_key: ParsedPublicKey =
        ParsedPublicKey::new(&ED25519, public_key_raw_bytes).unwrap();
    let parsed_public_key_raw_bytes = parsed_public_key.as_ref();
    let public_key_x509 = public_key.as_der().unwrap();
    let parsed_public_key_x509 = parsed_public_key.as_der().unwrap();
    let public_key_x509_bytes = public_key_x509.as_ref();
    let parsed_public_key_x509_bytes = parsed_public_key_x509.as_ref();

    // Test `AsRef<[u8]>`
    assert_eq!(public_key_raw_bytes, PUBLIC_KEY);
    assert_eq!(parsed_public_key_raw_bytes, PUBLIC_KEY);
    assert_eq!(public_key_x509_bytes, parsed_public_key_x509_bytes);

    assert!(ED25519
        .verify_sig(public_key_raw_bytes, message, sig.as_ref())
        .is_ok());
    assert!(ED25519
        .verify_sig(public_key_x509_bytes, message, sig.as_ref())
        .is_ok());
    assert!(ED25519
        .verify_sig(parsed_public_key_x509_bytes, message, sig.as_ref())
        .is_ok());

    // Test `Clone`.
    #[allow(clippy::clone_on_copy)]
    let _: <Ed25519KeyPair as KeyPair>::PublicKey = key_pair.public_key().clone();

    // Test `Copy`.
    let _: <Ed25519KeyPair as KeyPair>::PublicKey = *key_pair.public_key();

    // Test `Debug`.
    assert_eq!(PUBLIC_KEY_DEBUG, format!("{:?}", key_pair.public_key()));
    assert_eq!(
        format!(
            "Ed25519KeyPair {{ public_key: {:?} }}",
            key_pair.public_key()
        ),
        format!("{key_pair:?}")
    );
}

#[test]
fn test_to_pkcs8() {
    let rnd = SystemRandom::new();
    let key_pair_doc = Ed25519KeyPair::generate_pkcs8(&rnd).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(key_pair_doc.as_ref()).unwrap();

    let key_pair_export_doc = key_pair.to_pkcs8().unwrap();
    // Verify that the exported bytes match the original generated bytes
    assert_eq!(key_pair_doc.as_ref(), key_pair_export_doc.as_ref());
}

#[test]
fn test_to_pkcs8v1() {
    let rnd = SystemRandom::new();
    let key_pair_doc = Ed25519KeyPair::generate_pkcs8v1(&rnd).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(key_pair_doc.as_ref()).unwrap();

    let key_pair_export_doc = key_pair.to_pkcs8v1().unwrap();
    // Verify that the exported bytes match the original generated bytes
    assert_eq!(key_pair_doc.as_ref(), key_pair_export_doc.as_ref());
}

#[test]
fn test_seed() {
    let rnd = SystemRandom::new();
    let key_pair_doc = Ed25519KeyPair::generate_pkcs8(&rnd).unwrap();

    let key_pair = Ed25519KeyPair::from_pkcs8(key_pair_doc.as_ref()).unwrap();
    let seed = key_pair.seed().unwrap();
    let seed_buffer: Curve25519SeedBin = seed.as_be_bytes().unwrap();

    let pub_key = key_pair.public_key();

    let key_pair_copy =
        Ed25519KeyPair::from_seed_and_public_key(seed_buffer.as_ref(), pub_key.as_ref()).unwrap();
    let key_pair_copy_doc = key_pair_copy.to_pkcs8().unwrap();

    assert_eq!(key_pair_doc.as_ref(), key_pair_copy_doc.as_ref());

    let key_pair_seed_copy = Ed25519KeyPair::from_seed_unchecked(seed_buffer.as_ref()).unwrap();
    let key_pair_seed_copy_doc = key_pair_seed_copy.to_pkcs8().unwrap();

    assert_eq!(key_pair_doc.as_ref(), key_pair_seed_copy_doc.as_ref());
}

#[test]
fn test_ed25519ph_traits() {
    test::compile_time_assert_send::<Ed25519phVerifier>();
    test::compile_time_assert_sync::<Ed25519phVerifier>();
    test::compile_time_assert_clone::<Ed25519phVerifier>();
    test::compile_time_assert_eq::<Ed25519phVerificationAlgorithm>();
}

/// Test vectors from RFC 8032 and AWS-LC.
#[test]
fn test_signature_ed25519ph() {
    test::run(
        test_file!("data/ed25519ph_tests.txt"),
        |section, test_case| {
            assert_eq!(section, "");
            let seed = test_case.consume_bytes("SEED");
            let public_key = test_case.consume_bytes("PUB");
            let msg = test_case.consume_bytes("MESSAGE");
            let context = test_case.consume_bytes("CONTEXT");
            let expected_sig = test_case.consume_bytes("SIG");

            let digest = digest::digest(&digest::SHA512, &msg);
            let key_pair = Ed25519KeyPair::from_seed_and_public_key(&seed, &public_key).unwrap();

            let sig = key_pair.sign_ph(&msg, &context)?;
            assert_eq!(&expected_sig[..], sig.as_ref());
            let sig = key_pair.sign_ph_digest(&digest, &context)?;
            assert_eq!(&expected_sig[..], sig.as_ref());

            let parsed = ParsedPublicKey::new(&ED25519PH, &public_key).unwrap();
            let verifier = Ed25519phVerifier::new(&parsed).unwrap();
            verifier.verify_with_context(&msg, &context, &expected_sig)?;
            verifier.verify_digest_with_context(&digest, &context, &expected_sig)?;

            // These use an empty context.
            let expected_result = if context.is_empty() {
                Ok(())
            } else {
                Err(error::Unspecified)
            };
            let unparsed = UnparsedPublicKey::new(&ED25519PH, &public_key);
            for result in [
                verifier.verify(&msg, &expected_sig),
                verifier.verify_digest(&digest, &expected_sig),
                parsed.verify_sig(&msg, &expected_sig),
                parsed.verify_digest_sig(&digest, &expected_sig),
                unparsed.verify(&msg, &expected_sig),
                unparsed.verify_digest(&digest, &expected_sig),
            ] {
                assert_eq!(expected_result, result);
            }

            Ok(())
        },
    );
}

#[test]
fn test_ed25519ph_invalid_signature() {
    const MESSAGE: &[u8] = b"hello, world";
    const CONTEXT: &[u8] = b"context";

    let digest = digest::digest(&digest::SHA512, MESSAGE);
    let key_pair = Ed25519KeyPair::generate().unwrap();
    let verifier = Ed25519phVerifier::from(&key_pair);
    let sig = key_pair.sign_ph(MESSAGE, CONTEXT).unwrap();
    let sig = sig.as_ref();

    let assert_invalid = |verifier: &Ed25519phVerifier, context: &[u8], sig: &[u8]| {
        assert!(verifier.verify_with_context(MESSAGE, context, sig).is_err());
        assert!(verifier
            .verify_digest_with_context(&digest, context, sig)
            .is_err());
    };

    verifier.verify_with_context(MESSAGE, CONTEXT, sig).unwrap();

    // Wrong context
    assert_invalid(&verifier, b"", sig);
    assert_invalid(&verifier, b"contexT", sig);
    assert_invalid(&verifier, b"context\0", sig);

    // Wrong key
    let other_key_pair = Ed25519KeyPair::generate().unwrap();
    assert_invalid(&Ed25519phVerifier::from(&other_key_pair), CONTEXT, sig);

    // Tampered signature
    for index in [0, 31, 32, 63] {
        let mut sig = sig.to_vec();
        sig[index] ^= 1;
        assert_invalid(&verifier, CONTEXT, &sig);
    }

    // Wrong signature length
    assert_invalid(&verifier, CONTEXT, b"");
    assert_invalid(&verifier, CONTEXT, &sig[..63]);
    assert_invalid(&verifier, CONTEXT, &[sig, &[0]].concat());

    // Wrong message
    let other_digest = digest::digest(&digest::SHA512, b"hello");
    assert!(verifier
        .verify_with_context(b"hello", CONTEXT, sig)
        .is_err());
    assert!(verifier
        .verify_digest_with_context(&other_digest, CONTEXT, sig)
        .is_err());
}

/// Ed25519 and Ed25519ph signatures are not interchangeable, even with an empty context.
#[test]
fn test_ed25519ph_is_not_ed25519() {
    const MESSAGE: &[u8] = b"hello, world";

    let key_pair = Ed25519KeyPair::generate().unwrap();
    let public_key = key_pair.public_key().as_ref();
    let ed25519 = UnparsedPublicKey::new(&ED25519, public_key);
    let ed25519ph = UnparsedPublicKey::new(&ED25519PH, public_key);

    let sig = key_pair.sign(MESSAGE);
    ed25519.verify(MESSAGE, sig.as_ref()).unwrap();
    assert!(ed25519ph.verify(MESSAGE, sig.as_ref()).is_err());

    let sig = key_pair.sign_ph(MESSAGE, b"").unwrap();
    ed25519ph.verify(MESSAGE, sig.as_ref()).unwrap();
    assert!(ed25519.verify(MESSAGE, sig.as_ref()).is_err());

    // A key parsed for Ed25519 can't be used for Ed25519ph.
    assert!(Ed25519phVerifier::new(&ed25519.parse().unwrap()).is_err());
    assert!(Ed25519phVerifier::try_from(&ed25519ph.parse().unwrap()).is_ok());
}

#[test]
fn test_ed25519ph_context_len() {
    const MESSAGE: &[u8] = b"hello, world";

    let digest = digest::digest(&digest::SHA512, MESSAGE);
    let key_pair = Ed25519KeyPair::generate().unwrap();
    let verifier = Ed25519phVerifier::from(&key_pair);

    let context = [7; MAX_SIGNATURE_CONTEXT_LEN];
    let sig = key_pair.sign_ph(MESSAGE, &context).unwrap();
    verifier
        .verify_with_context(MESSAGE, &context, sig.as_ref())
        .unwrap();

    let context = [7; MAX_SIGNATURE_CONTEXT_LEN + 1];
    assert!(key_pair.sign_ph(MESSAGE, &context).is_err());
    assert!(key_pair.sign_ph_digest(&digest, &context).is_err());
    assert!(verifier
        .verify_with_context(MESSAGE, &context, sig.as_ref())
        .is_err());
    assert!(verifier
        .verify_digest_with_context(&digest, &context, sig.as_ref())
        .is_err());
}

#[test]
fn test_ed25519ph_digest_algorithm() {
    const MESSAGE: &[u8] = b"hello, world";

    let key_pair = Ed25519KeyPair::generate().unwrap();
    let verifier = Ed25519phVerifier::from(&key_pair);
    let sig = key_pair.sign_ph(MESSAGE, b"").unwrap();

    // SHA3-512 digests have the same length as SHA-512 digests.
    for algorithm in [&digest::SHA256, &digest::SHA3_512] {
        let digest = digest::digest(algorithm, MESSAGE);
        assert!(key_pair.sign_ph_digest(&digest, b"").is_err());
        assert!(verifier.verify_digest(&digest, sig.as_ref()).is_err());
    }

    let digest = digest::digest(&digest::SHA512, MESSAGE);
    let digest = digest::Digest::import_less_safe(digest.as_ref(), &digest::SHA512).unwrap();
    assert_eq!(
        sig.as_ref(),
        key_pair.sign_ph_digest(&digest, b"").unwrap().as_ref()
    );
    verifier.verify_digest(&digest, sig.as_ref()).unwrap();
}

#[test]
fn test_ed25519ph_x509_public_key() {
    const MESSAGE: &[u8] = b"hello, world";

    let key_pair = Ed25519KeyPair::generate().unwrap();
    let der = key_pair.public_key().as_der().unwrap();
    let sig = key_pair.sign_ph(MESSAGE, b"").unwrap();

    UnparsedPublicKey::new(&ED25519PH, der.as_ref())
        .verify(MESSAGE, sig.as_ref())
        .unwrap();
    assert!(ParsedPublicKey::new(&ED25519PH, [0; 31]).is_err());

    assert_eq!(
        format!(
            "Ed25519phVerifier {{ public_key: \"{}\" }}",
            test::to_hex(key_pair.public_key())
        ),
        format!("{:?}", Ed25519phVerifier::from(&key_pair))
    );
}
