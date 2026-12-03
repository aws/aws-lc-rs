// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use std::error::Error;

use aws_lc_rs::kdf::{
    get_kbkdf_ctr_hmac_algorithm, get_sshkdf_algorithm, get_sskdf_digest_algorithm,
    get_sskdf_hmac_algorithm, kbkdf_ctr_hmac, sshkdf, sskdf_digest, sskdf_hmac,
    KbkdfCtrHmacAlgorithm, KbkdfCtrHmacAlgorithmId, SshkdfAlgorithm, SshkdfAlgorithmId,
    SshkdfKeyType, SskdfDigestAlgorithm, SskdfDigestAlgorithmId, SskdfHmacAlgorithm,
    SskdfHmacAlgorithmId,
};
use aws_lc_rs::{digest, test, test_file};

#[derive(Clone, Copy)]
enum SskdfVariant {
    Digest,
    Hmac,
}

impl TryFrom<String> for SskdfVariant {
    type Error = Box<dyn Error>;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "DIGEST" => Ok(SskdfVariant::Digest),
            "HMAC" => Ok(SskdfVariant::Hmac),
            _ => Err(format!("unsupported sskdf variant: {value:?}").into()),
        }
    }
}

#[derive(Clone, Copy)]
enum Hash {
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl TryFrom<String> for Hash {
    type Error = Box<dyn Error>;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "SHA-224" => Ok(Hash::Sha224),
            "SHA-256" => Ok(Hash::Sha256),
            "SHA-384" => Ok(Hash::Sha384),
            "SHA-512" => Ok(Hash::Sha512),
            _ => Err(format!("unsupported hash: {value:?}").into()),
        }
    }
}

impl From<Hash> for &'static SskdfHmacAlgorithm {
    fn from(value: Hash) -> Self {
        get_sskdf_hmac_algorithm(match value {
            Hash::Sha224 => SskdfHmacAlgorithmId::Sha224,
            Hash::Sha256 => SskdfHmacAlgorithmId::Sha256,
            Hash::Sha384 => SskdfHmacAlgorithmId::Sha384,
            Hash::Sha512 => SskdfHmacAlgorithmId::Sha512,
        })
        .expect("hash supported")
    }
}

impl From<Hash> for &'static SskdfDigestAlgorithm {
    fn from(value: Hash) -> Self {
        get_sskdf_digest_algorithm(match value {
            Hash::Sha224 => SskdfDigestAlgorithmId::Sha224,
            Hash::Sha256 => SskdfDigestAlgorithmId::Sha256,
            Hash::Sha384 => SskdfDigestAlgorithmId::Sha384,
            Hash::Sha512 => SskdfDigestAlgorithmId::Sha512,
        })
        .expect("hash supported")
    }
}

impl From<Hash> for &'static KbkdfCtrHmacAlgorithm {
    fn from(value: Hash) -> Self {
        get_kbkdf_ctr_hmac_algorithm(match value {
            Hash::Sha224 => KbkdfCtrHmacAlgorithmId::Sha224,
            Hash::Sha256 => KbkdfCtrHmacAlgorithmId::Sha256,
            Hash::Sha384 => KbkdfCtrHmacAlgorithmId::Sha384,
            Hash::Sha512 => KbkdfCtrHmacAlgorithmId::Sha512,
        })
        .expect("hash supported")
    }
}

#[test]
fn sskdf() {
    test::run(test_file!("data/sskdf.txt"), |_section, tc| {
        const EMPTY_SLICE: &[u8] = &[];

        let hash: Hash = tc.consume_string("HASH").try_into().unwrap();
        let variant: SskdfVariant = tc.consume_string("VARIANT").try_into().unwrap();

        let secret = tc.consume_bytes("SECRET");
        let info = tc.consume_optional_bytes("INFO");
        let salt = tc.consume_optional_bytes("SALT");
        let expect = tc.consume_bytes("EXPECT");

        let info = if let Some(v) = &info {
            v.as_slice()
        } else {
            EMPTY_SLICE
        };

        let salt = if let Some(v) = &salt {
            v.as_slice()
        } else {
            EMPTY_SLICE
        };

        match variant {
            SskdfVariant::Digest => {
                assert_sskdf_digest(hash.into(), &secret, info, &expect);
            }
            SskdfVariant::Hmac => assert_sskdf_hmac(hash.into(), &secret, info, salt, &expect),
        }

        Ok(())
    });
}

fn assert_sskdf_digest(
    algorithm: &'static SskdfDigestAlgorithm,
    secret: &[u8],
    info: &[u8],
    expect: &[u8],
) {
    let mut output = vec![0u8; expect.len()];
    sskdf_digest(algorithm, secret, info, output.as_mut_slice()).unwrap();
    assert_eq!(expect, output.as_slice());
}

fn assert_sskdf_hmac(
    algorithm: &'static SskdfHmacAlgorithm,
    secret: &[u8],
    info: &[u8],
    salt: &[u8],
    expect: &[u8],
) {
    let mut output = vec![0u8; expect.len()];
    sskdf_hmac(algorithm, secret, info, salt, output.as_mut_slice()).unwrap();
    assert_eq!(expect, output.as_slice());
}

#[test]
fn hkdf_ctr_hmac() {
    test::run(test_file!("data/kbkdf_counter.txt"), |_section, tc| {
        let hash: Hash = tc.consume_string("HASH").try_into().unwrap();
        let secret = tc.consume_bytes("SECRET");
        let info = tc.consume_bytes("INFO");
        let expect = tc.consume_bytes("EXPECT");

        let mut output = vec![0u8; expect.len()];
        kbkdf_ctr_hmac(hash.into(), &secret, &info, output.as_mut_slice()).unwrap();
        assert_eq!(expect, output.as_slice());

        Ok(())
    });
}

/// Each `SshkdfKeyType`, with the character that RFC 4253 section 7.2 assigns to it.
const SSHKDF_KEY_TYPES: [(SshkdfKeyType, u8); 6] = [
    (SshkdfKeyType::InitialIvClientToServer, b'A'),
    (SshkdfKeyType::InitialIvServerToClient, b'B'),
    (SshkdfKeyType::EncryptionKeyClientToServer, b'C'),
    (SshkdfKeyType::EncryptionKeyServerToClient, b'D'),
    (SshkdfKeyType::IntegrityKeyClientToServer, b'E'),
    (SshkdfKeyType::IntegrityKeyServerToClient, b'F'),
];

fn sshkdf_algorithm(hash: &str) -> (&'static SshkdfAlgorithm, &'static digest::Algorithm) {
    let (id, digest_alg) = match hash {
        "SHA-1" => (
            SshkdfAlgorithmId::Sha1ForLegacyUseOnly,
            &digest::SHA1_FOR_LEGACY_USE_ONLY,
        ),
        "SHA-224" => (SshkdfAlgorithmId::Sha224, &digest::SHA224),
        "SHA-256" => (SshkdfAlgorithmId::Sha256, &digest::SHA256),
        "SHA-384" => (SshkdfAlgorithmId::Sha384, &digest::SHA384),
        "SHA-512" => (SshkdfAlgorithmId::Sha512, &digest::SHA512),
        _ => panic!("unsupported hash: {hash:?}"),
    };
    (
        get_sshkdf_algorithm(id).expect("hash supported"),
        digest_alg,
    )
}

/// The key derivation of RFC 4253 section 7.2, written out with the digest API:
///
/// ```text
/// K1 = HASH(K || H || X || session_id)
/// K2 = HASH(K || H || K1)
/// K3 = HASH(K || H || K1 || K2)
/// ...
/// key = K1 || K2 || K3 || ...
/// ```
fn sshkdf_reference(
    digest_alg: &'static digest::Algorithm,
    shared_secret: &[u8],
    exchange_hash: &[u8],
    session_id: &[u8],
    key_type_char: u8,
    output_len: usize,
) -> Vec<u8> {
    let mut ctx = digest::Context::new(digest_alg);
    ctx.update(shared_secret);
    ctx.update(exchange_hash);
    ctx.update(&[key_type_char]);
    ctx.update(session_id);
    let mut key = ctx.finish().as_ref().to_vec();

    while key.len() < output_len {
        let mut ctx = digest::Context::new(digest_alg);
        ctx.update(shared_secret);
        ctx.update(exchange_hash);
        ctx.update(&key);
        key.extend_from_slice(ctx.finish().as_ref());
    }

    key.truncate(output_len);
    key
}

#[test]
fn sshkdf_cavp() {
    test::run(test_file!("data/sshkdf.txt"), |_section, tc| {
        let (algorithm, digest_alg) = sshkdf_algorithm(&tc.consume_string("HASH"));
        let count = tc.consume_usize("COUNT");
        let shared_secret = tc.consume_bytes("K");
        let exchange_hash = tc.consume_bytes("H");
        let session_id = tc.consume_bytes("SESSION_ID");

        let expected = [
            tc.consume_bytes("INITIAL_IV_C2S"),
            tc.consume_bytes("INITIAL_IV_S2C"),
            tc.consume_bytes("ENCRYPTION_KEY_C2S"),
            tc.consume_bytes("ENCRYPTION_KEY_S2C"),
            tc.consume_bytes("INTEGRITY_KEY_C2S"),
            tc.consume_bytes("INTEGRITY_KEY_S2C"),
        ];

        for ((key_type, key_type_char), expect) in SSHKDF_KEY_TYPES.into_iter().zip(expected) {
            let mut output = vec![0u8; expect.len()];
            sshkdf(
                algorithm,
                &shared_secret,
                &exchange_hash,
                &session_id,
                key_type,
                output.as_mut_slice(),
            )
            .unwrap();
            assert_eq!(expect, output, "{algorithm:?} COUNT {count} {key_type:?}");

            // Keep the reference implementation honest too.
            assert_eq!(
                expect,
                sshkdf_reference(
                    digest_alg,
                    &shared_secret,
                    &exchange_hash,
                    &session_id,
                    key_type_char,
                    expect.len(),
                ),
                "{algorithm:?} COUNT {count} {key_type:?}"
            );
        }

        Ok(())
    });
}

/// The CAVP vectors never ask for more than two digests of output, and for more than one digest
/// only with SHA-1. This covers the extension of the output for every algorithm.
#[test]
fn sshkdf_output_lengths() {
    // An `mpint`: a 4-byte length followed by the value.
    let mut shared_secret = vec![0x00, 0x00, 0x00, 0x20];
    shared_secret.extend((1..=0x20).map(|i: u8| i.wrapping_mul(7)));
    let exchange_hash: Vec<u8> = (0..48).map(|i: u8| i.wrapping_mul(11)).collect();
    let session_id: Vec<u8> = (0..48)
        .map(|i: u8| i.wrapping_mul(13).wrapping_add(1))
        .collect();

    for hash in ["SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"] {
        let (algorithm, digest_alg) = sshkdf_algorithm(hash);
        let digest_len = digest_alg.output_len();

        for output_len in [
            1,
            digest_len - 1,
            digest_len,
            digest_len + 1,
            2 * digest_len,
            2 * digest_len + 1,
            5 * digest_len - 1,
            1024,
        ] {
            for (key_type, key_type_char) in SSHKDF_KEY_TYPES {
                let mut output = vec![0u8; output_len];
                sshkdf(
                    algorithm,
                    &shared_secret,
                    &exchange_hash,
                    &session_id,
                    key_type,
                    output.as_mut_slice(),
                )
                .unwrap();

                assert_eq!(
                    sshkdf_reference(
                        digest_alg,
                        &shared_secret,
                        &exchange_hash,
                        &session_id,
                        key_type_char,
                        output_len,
                    ),
                    output,
                    "{algorithm:?} {key_type:?} output_len {output_len}"
                );
            }
        }
    }
}
