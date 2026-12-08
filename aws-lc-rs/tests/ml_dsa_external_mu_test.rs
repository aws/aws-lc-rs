// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![cfg(feature = "unstable")]

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::ml_dsa::{ExternalMu, MuContext, MU_LEN};
use aws_lc_rs::signature::{
    KeyPair, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    PqdsaVerifier, UnparsedPublicKey, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING,
    ML_DSA_87, ML_DSA_87_SIGNING,
};
use aws_lc_rs::{test, test_file};

const ALGORITHMS: &[(&PqdsaSigningAlgorithm, &PqdsaVerificationAlgorithm)] = &[
    (&ML_DSA_44_SIGNING, &ML_DSA_44),
    (&ML_DSA_65_SIGNING, &ML_DSA_65),
    (&ML_DSA_87_SIGNING, &ML_DSA_87),
];

/// Derives `mu` over `message` with a single update.
fn compute_mu(public_key: &PqdsaVerifier, message: &[u8], context: &[u8]) -> ExternalMu {
    let mut mu_context = MuContext::new_with_context(public_key, context).expect("mu context");
    mu_context.update(message).expect("update");
    mu_context.finish().expect("finish")
}

/// Pins this crate's `mu` derivation against AWS-LC's internal one, using known-good
/// signatures produced over the message (not over `mu`). If the SHAKE256 composition,
/// the `tr` binding, or the pure-mode domain separator were wrong, `mu` would differ
/// from what AWS-LC computes internally and these verifications would fail.
macro_rules! mldsa_external_mu_sigver_test {
    ($file:literal, $verification:expr) => {
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let public_key = test_case.consume_bytes("PUBLIC");
            let message = test_case.consume_bytes("MESSAGE");
            let signature = test_case.consume_bytes("SIGNATURE");
            let context = test_case.consume_bytes("CONTEXT");
            let expected_result = test_case.consume_bool("RESULT");

            let parsed = ParsedPublicKey::new($verification, public_key.as_slice()).unwrap();
            let verifier = PqdsaVerifier::new(&parsed).unwrap();
            let mu = compute_mu(&verifier, &message, &context);

            assert_eq!(
                verifier.verify_external_mu(&mu, &signature).is_ok(),
                expected_result
            );

            // The generic verifier uses an empty context. Non-empty vectors are verified
            // externally above on every build, including bundled FIPS.
            if context.is_empty() {
                assert_eq!(
                    parsed.verify_sig(&message, &signature).is_ok(),
                    expected_result
                );
                let mut stream = MuContext::new(&verifier).unwrap();
                stream.update(&message).unwrap();
                assert_eq!(stream.finish().unwrap().as_ref(), mu.as_ref());
            }
            Ok(())
        });
    };
}

#[test]
fn mldsa_44_external_mu_sigver_test() {
    mldsa_external_mu_sigver_test!("data/MLDSA_44_sigVer.txt", &ML_DSA_44);
    mldsa_external_mu_sigver_test!("data/MLDSA_44_sigVer_context.txt", &ML_DSA_44);
}

#[test]
fn mldsa_65_external_mu_sigver_test() {
    mldsa_external_mu_sigver_test!("data/MLDSA_65_sigVer.txt", &ML_DSA_65);
    mldsa_external_mu_sigver_test!("data/MLDSA_65_sigVer_context.txt", &ML_DSA_65);
}

#[test]
fn mldsa_87_external_mu_sigver_test() {
    mldsa_external_mu_sigver_test!("data/MLDSA_87_sigVer.txt", &ML_DSA_87);
    mldsa_external_mu_sigver_test!("data/MLDSA_87_sigVer_context.txt", &ML_DSA_87);
}

fn generate_keys(
    signing_alg: &'static PqdsaSigningAlgorithm,
    verify_alg: &'static PqdsaVerificationAlgorithm,
) -> (PqdsaKeyPair, PqdsaVerifier) {
    let key_pair = PqdsaKeyPair::generate(signing_alg).expect("keygen");
    let parsed =
        ParsedPublicKey::new(verify_alg, key_pair.public_key().as_ref()).expect("parse public key");
    let verifier = PqdsaVerifier::new(&parsed).expect("verifier");
    (key_pair, verifier)
}

#[test]
fn test_external_mu_round_trip() {
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let message = b"external mu round trip";

        let mu = compute_mu(&verifier, message, b"");
        assert_eq!(mu.as_ref().len(), MU_LEN);
        assert_eq!(mu.algorithm(), verify_alg);

        let mut signature = vec![0u8; signing_alg.signature_len()];
        let len = key_pair
            .sign_external_mu(&mu, &mut signature)
            .expect("sign");
        assert_eq!(len, signing_alg.signature_len());
        verifier
            .verify_external_mu(&mu, &signature)
            .expect("verify");

        // A different message yields a different mu, which the signature does not match.
        let other_mu = compute_mu(&verifier, b"a different message", b"");
        assert_ne!(mu.as_ref(), other_mu.as_ref());
        assert!(verifier.verify_external_mu(&other_mu, &signature).is_err());
    }
}

#[test]
fn test_external_mu_streaming_matches_one_shot() {
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let message: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let expected = compute_mu(&verifier, &message, b"");

        // Chunked in a variety of ways, from both constructors.
        for chunk_size in [1, 7, 64, 333, 1000, 4096] {
            for mut mu_context in [
                MuContext::new(&verifier).expect("new"),
                MuContext::new_with_context(&verifier, b"").expect("new with empty context"),
            ] {
                for chunk in message.chunks(chunk_size) {
                    mu_context.update(chunk).expect("update");
                }
                assert_eq!(
                    mu_context.finish().expect("finish").as_ref(),
                    expected.as_ref(),
                    "chunk size {chunk_size}"
                );
            }
        }

        // Zero updates is the empty message, and matches a single update with an empty slice.
        let mu_context = MuContext::new(&verifier).expect("context");
        assert_eq!(mu_context.algorithm(), verify_alg);
        assert_eq!(
            mu_context.finish().expect("finish").as_ref(),
            compute_mu(&verifier, b"", b"").as_ref()
        );

        // A streamed mu is a fully-fledged mu: it signs and verifies.
        let mut signature = vec![0u8; signing_alg.signature_len()];
        key_pair
            .sign_external_mu(&expected, &mut signature)
            .expect("sign");
        verifier
            .verify_external_mu(&expected, &signature)
            .expect("verify");
        UnparsedPublicKey::new(verify_alg, key_pair.public_key().as_ref())
            .verify(&message, &signature)
            .expect("streamed-mu signature should verify in pure mode");
    }
}

#[test]
fn test_mu_context_clone_forks_state() {
    let (_key_pair, verifier) = generate_keys(&ML_DSA_44_SIGNING, &ML_DSA_44);
    let mut mu_context = MuContext::new(&verifier).expect("context");
    mu_context.update(b"common prefix").expect("update");

    let mut fork = mu_context.clone();
    mu_context.update(b"-a").expect("update");
    fork.update(b"-b").expect("update");

    let mu_a = mu_context.finish().expect("finish");
    let mu_b = fork.finish().expect("finish");
    assert_ne!(mu_a.as_ref(), mu_b.as_ref());
    assert_eq!(
        mu_a.as_ref(),
        compute_mu(&verifier, b"common prefix-a", b"").as_ref()
    );
    assert_eq!(
        mu_b.as_ref(),
        compute_mu(&verifier, b"common prefix-b", b"").as_ref()
    );
}

#[test]
fn test_mu_context_clone_reuses_key_and_context() {
    // The documented way to derive mu for many messages without re-hashing the key.
    let (key_pair, verifier) = generate_keys(&ML_DSA_44_SIGNING, &ML_DSA_44);
    let template = MuContext::new_with_context(&verifier, b"protocol").expect("context");
    let mut signature = vec![0u8; ML_DSA_44_SIGNING.signature_len()];
    for message in [&b""[..], b"first", b"second"] {
        let mut mu_context = template.clone();
        mu_context.update(message).expect("update");
        let mu = mu_context.finish().expect("finish");
        assert_eq!(
            mu.as_ref(),
            compute_mu(&verifier, message, b"protocol").as_ref()
        );
        // The clone keeps the key binding.
        let len = key_pair
            .sign_external_mu(&mu, &mut signature)
            .expect("sign");
        verifier
            .verify_external_mu(&mu, &signature[..len])
            .expect("verify");
    }
}

#[test]
fn test_external_mu_interchangeable_with_pure_mode() {
    // The bundled FIPS module rejects non-empty contexts on the ordinary sign/verify path.
    let supports_nonempty_context =
        !cfg!(feature = "fips") || aws_lc_rs::fips_version().is_some_and(|version| version >= 5);
    let message = b"interchangeable with pure mode";
    let max_context = [0x42; 255];
    let overlong_context = [0x42; 256];
    let mut wrong_context = max_context;
    *wrong_context.last_mut().unwrap() ^= 1;
    let cases: [(&[u8], &[u8]); 3] = [(b"", b""), (message, b""), (message, &max_context)];

    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);

        assert!(MuContext::new_with_context(&verifier, &overlong_context).is_err());

        let mut signature = vec![0u8; signing_alg.signature_len()];
        for (message, context) in cases {
            let mu = compute_mu(&verifier, message, context);
            let mut stream = MuContext::new_with_context(&verifier, context).expect("context");
            for chunk in message.chunks(8) {
                stream.update(chunk).expect("update");
            }
            assert_eq!(stream.finish().expect("finish").as_ref(), mu.as_ref());
            if context.is_empty() {
                let mut stream = MuContext::new(&verifier).expect("context");
                stream.update(message).expect("update");
                assert_eq!(stream.finish().expect("finish").as_ref(), mu.as_ref());
            }

            let len = key_pair
                .sign_external_mu(&mu, &mut signature)
                .expect("external-mu sign");
            verifier
                .verify_external_mu(&mu, &signature[..len])
                .expect("external-mu verify");
            if !context.is_empty() {
                let wrong_mu = compute_mu(&verifier, message, &wrong_context);
                assert!(verifier
                    .verify_external_mu(&wrong_mu, &signature[..len])
                    .is_err());
            }

            if context.is_empty() || supports_nonempty_context {
                verifier
                    .verify_with_context(message, context, &signature[..len])
                    .expect("external-mu signature should verify in pure mode");
                let len = key_pair
                    .sign_with_context(message, context, &mut signature)
                    .expect("pure-mode sign");
                verifier
                    .verify_external_mu(&mu, &signature[..len])
                    .expect("pure-mode signature should verify against external mu");
            }
        }
    }
}

#[test]
fn test_external_mu_binds_to_public_key() {
    // mu incorporates tr = SHAKE256(public_key), so two keys of the same parameter set
    // produce different mu values for the same message, and signatures do not cross over.
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair_a, verifier_a) = generate_keys(signing_alg, verify_alg);
        let (_, verifier_b) = generate_keys(signing_alg, verify_alg);
        let message = b"bound to the public key";

        let mu_a = compute_mu(&verifier_a, message, b"");
        let mu_b = compute_mu(&verifier_b, message, b"");
        assert_ne!(mu_a.as_ref(), mu_b.as_ref());

        let mut sig_a = vec![0u8; signing_alg.signature_len()];
        key_pair_a
            .sign_external_mu(&mu_a, &mut sig_a)
            .expect("sign");
        verifier_a
            .verify_external_mu(&mu_a, &sig_a)
            .expect("verify");
        assert!(verifier_b.verify_external_mu(&mu_b, &sig_a).is_err());

        // A mu derived under a different key of the same parameter set is caught up front,
        // rather than silently producing a signature that verifies under no key at all.
        assert!(key_pair_a.sign_external_mu(&mu_b, &mut sig_a).is_err());
        assert!(verifier_a.verify_external_mu(&mu_b, &sig_a).is_err());
    }
}

#[test]
fn test_external_mu_import_less_safe() {
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let mu = compute_mu(&verifier, b"imported", b"");

        // Round trip through raw bytes.
        let imported = ExternalMu::import_less_safe(mu.as_ref(), verify_alg).expect("import");
        assert_eq!(imported.as_ref(), mu.as_ref());
        assert_eq!(imported.algorithm(), verify_alg);

        let mut signature = vec![0u8; signing_alg.signature_len()];
        key_pair
            .sign_external_mu(&imported, &mut signature)
            .expect("sign");
        verifier
            .verify_external_mu(&imported, &signature)
            .expect("verify");

        // Only exactly MU_LEN bytes are accepted.
        for bad_len in [0, 1, 32, MU_LEN - 1, MU_LEN + 1, 128] {
            assert!(
                ExternalMu::import_less_safe(&vec![0u8; bad_len], verify_alg).is_err(),
                "{bad_len} bytes should be rejected"
            );
        }

        // A tampered mu fails verification.
        let mut tampered = mu.as_ref().to_vec();
        tampered[0] ^= 0x01;
        let tampered = ExternalMu::import_less_safe(&tampered, verify_alg).expect("import");
        assert!(verifier.verify_external_mu(&tampered, &signature).is_err());
    }
}

#[test]
fn test_imported_mu_is_not_key_bound() {
    // Importing discards the provenance that lets sign/verify reject a mu belonging to
    // another key of the same parameter set. That is the "less safe" in the name.
    //
    // Note carefully what the resulting signature is and is not. External-mu verification
    // takes mu on faith -- it does not re-derive it -- so the verifier for key A accepts the
    // signature against the mismatched mu. But it is not a valid signature over the original
    // message under either key, so nothing outside this one pairing accepts it. That is
    // exactly the blind-signing hazard `import_less_safe` warns about, and the reason a
    // derived mu carries its key binding.
    let message = b"cross key";
    let (key_pair_a, verifier_a) = generate_keys(&ML_DSA_44_SIGNING, &ML_DSA_44);
    let (key_pair_b, verifier_b) = generate_keys(&ML_DSA_44_SIGNING, &ML_DSA_44);
    let mu_b = compute_mu(&verifier_b, message, b"");

    let mut sig = vec![0u8; ML_DSA_44_SIGNING.signature_len()];
    assert!(
        key_pair_a.sign_external_mu(&mu_b, &mut sig).is_err(),
        "a derived mu is key-bound"
    );

    let imported = ExternalMu::import_less_safe(mu_b.as_ref(), &ML_DSA_44).expect("import");
    let len = key_pair_a
        .sign_external_mu(&imported, &mut sig)
        .expect("an imported mu is not key-bound");
    let sig = &sig[..len];

    // External-mu verification does not re-derive mu, so this pairing is accepted.
    verifier_a
        .verify_external_mu(&imported, sig)
        .expect("mu taken on faith");

    // It is not a signature over the message under either key.
    for public_key in [key_pair_a.public_key(), key_pair_b.public_key()] {
        assert!(
            UnparsedPublicKey::new(&ML_DSA_44, public_key.as_ref())
                .verify(message, sig)
                .is_err(),
            "not a valid signature over the message"
        );
    }
    // Nor against the mu that key A would actually derive for that message.
    assert!(verifier_a
        .verify_external_mu(&compute_mu(&verifier_a, message, b""), sig)
        .is_err());
}

#[test]
fn test_external_mu_algorithm_mismatch_rejected() {
    // A mu computed for one parameter set is meaningless for another; both sign and verify
    // reject it rather than silently operating on the wrong representative.
    let (key_pair_44, verifier_44) = generate_keys(&ML_DSA_44_SIGNING, &ML_DSA_44);
    let (key_pair_65, verifier_65) = generate_keys(&ML_DSA_65_SIGNING, &ML_DSA_65);

    let mu_44 = compute_mu(&verifier_44, b"mismatch", b"");
    let mu_65 = compute_mu(&verifier_65, b"mismatch", b"");

    let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
    assert!(key_pair_44.sign_external_mu(&mu_65, &mut sig).is_err());
    assert!(key_pair_65.sign_external_mu(&mu_44, &mut sig).is_err());

    let len = key_pair_44
        .sign_external_mu(&mu_44, &mut sig)
        .expect("sign");
    assert!(verifier_65.verify_external_mu(&mu_44, &sig[..len]).is_err());
    assert!(verifier_44.verify_external_mu(&mu_65, &sig[..len]).is_err());

    // Importing under the wrong parameter set is also rejected, even though every ML-DSA
    // parameter set uses the same mu length.
    let imported = ExternalMu::import_less_safe(mu_44.as_ref(), &ML_DSA_65).expect("import");
    assert!(key_pair_44.sign_external_mu(&imported, &mut sig).is_err());
    assert!(verifier_44
        .verify_external_mu(&imported, &sig[..len])
        .is_err());
}

#[test]
fn test_external_mu_signature_buffer_too_small() {
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let mu = compute_mu(&verifier, b"short buffer", b"");

        let mut too_small = vec![0u8; signing_alg.signature_len() - 1];
        assert!(key_pair.sign_external_mu(&mu, &mut too_small).is_err());

        // An oversized buffer is fine; only signature_len bytes are written.
        let mut oversized = vec![0u8; signing_alg.signature_len() + 64];
        let len = key_pair
            .sign_external_mu(&mu, &mut oversized)
            .expect("sign");
        assert_eq!(len, signing_alg.signature_len());
    }
}

#[test]
fn test_external_mu_accepts_x509_public_key() {
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let x509 = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(key_pair.public_key())
            .expect("as_der");
        let parsed_x509 = ParsedPublicKey::new(verify_alg, x509.as_ref()).expect("parse x509");
        let verifier_x509 = PqdsaVerifier::new(&parsed_x509).expect("verifier");

        let mu = compute_mu(&verifier, b"x509 encoded key", b"");
        let mu_x509 = compute_mu(&verifier_x509, b"x509 encoded key", b"");
        assert_eq!(
            mu.as_ref(),
            mu_x509.as_ref(),
            "mu must be derived from the raw public key regardless of input encoding"
        );

        // The key binding is checked against the raw key, too.
        let mut signature = vec![0u8; signing_alg.signature_len()];
        key_pair
            .sign_external_mu(&mu_x509, &mut signature)
            .expect("sign");
        verifier_x509
            .verify_external_mu(&mu, &signature)
            .expect("verify");
    }
}

#[test]
fn test_external_mu_with_key_pair_verifier() {
    // `PqdsaVerifier::from(&PqdsaKeyPair)` shares the private key; deriving `mu` and the
    // key-binding check must still hash only its public half.
    for &(signing_alg, verify_alg) in ALGORITHMS {
        let (key_pair, verifier) = generate_keys(signing_alg, verify_alg);
        let key_pair_verifier = PqdsaVerifier::from(&key_pair);

        let mu = compute_mu(&key_pair_verifier, b"key pair verifier", b"");
        assert_eq!(
            mu.as_ref(),
            compute_mu(&verifier, b"key pair verifier", b"").as_ref()
        );

        let mut signature = vec![0u8; signing_alg.signature_len()];
        let len = key_pair
            .sign_external_mu(&mu, &mut signature)
            .expect("sign");
        for verifier in [&verifier, &key_pair_verifier] {
            verifier
                .verify_external_mu(&mu, &signature[..len])
                .expect("verify");
        }
    }
}

#[test]
fn test_external_mu_types_are_send_and_sync() {
    // `MuContext` relies on auto traits through a raw-pointer-holding field, so pin the
    // property down.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ExternalMu>();
    assert_send_sync::<MuContext>();
}

#[test]
fn test_external_mu_accessors_and_debug() {
    let (_, verifier) = generate_keys(&ML_DSA_65_SIGNING, &ML_DSA_65);

    // FIPS 204 fixes mu at 64 bytes for every ML-DSA parameter set.
    assert_eq!(MU_LEN, 64);

    // Like `Digest`, the Debug output is the algorithm followed by the value as hex.
    let mu = compute_mu(&verifier, b"debug", b"");
    assert_eq!(
        format!("{mu:?}"),
        format!(
            "ExternalMu(ML_DSA_65:{})",
            aws_lc_rs::test::to_hex(mu.as_ref())
        )
    );

    assert!(format!("{:?}", MuContext::new(&verifier).unwrap()).contains("MuContext"));

    // Clone
    let cloned = mu.clone();
    assert_eq!(cloned.as_ref(), mu.as_ref());
}
