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
use aws_lc_rs::{test, test_file};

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

fn sshkdf_algorithm(hash: &str) -> &'static SshkdfAlgorithm {
    get_sshkdf_algorithm(match hash {
        "SHA-1" => SshkdfAlgorithmId::Sha1,
        "SHA-224" => SshkdfAlgorithmId::Sha224,
        "SHA-256" => SshkdfAlgorithmId::Sha256,
        "SHA-384" => SshkdfAlgorithmId::Sha384,
        "SHA-512" => SshkdfAlgorithmId::Sha512,
        _ => panic!("unsupported hash: {hash:?}"),
    })
    .expect("hash supported")
}

#[test]
fn sshkdf_algorithm_identity() {
    let sha256 = sshkdf_algorithm("SHA-256");
    assert_eq!(sha256, sshkdf_algorithm("SHA-256"));
    assert_ne!(sha256, sshkdf_algorithm("SHA-512"));
    assert_eq!(sha256.id(), SshkdfAlgorithmId::Sha256);
}

#[test]
fn sshkdf_cavp() {
    test::run(test_file!("data/sshkdf.txt"), |_section, tc| {
        let algorithm = sshkdf_algorithm(&tc.consume_string("HASH"));
        let shared_secret = tc.consume_bytes("K");
        let exchange_hash = tc.consume_bytes("H");
        let session_id = tc.consume_bytes("SESSION_ID");

        for (key_type, name) in [
            (
                SshkdfKeyType::InitialIvClientToServer,
                "INITIAL_IV_CLIENT_TO_SERVER",
            ),
            (
                SshkdfKeyType::InitialIvServerToClient,
                "INITIAL_IV_SERVER_TO_CLIENT",
            ),
            (
                SshkdfKeyType::EncryptionKeyClientToServer,
                "ENCRYPTION_KEY_CLIENT_TO_SERVER",
            ),
            (
                SshkdfKeyType::EncryptionKeyServerToClient,
                "ENCRYPTION_KEY_SERVER_TO_CLIENT",
            ),
            (
                SshkdfKeyType::IntegrityKeyClientToServer,
                "INTEGRITY_KEY_CLIENT_TO_SERVER",
            ),
            (
                SshkdfKeyType::IntegrityKeyServerToClient,
                "INTEGRITY_KEY_SERVER_TO_CLIENT",
            ),
        ] {
            let expect = tc.consume_bytes(name);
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
            assert_eq!(expect, output, "{name} with {algorithm:?}");
        }

        Ok(())
    });
}
