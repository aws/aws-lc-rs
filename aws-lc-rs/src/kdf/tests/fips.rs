// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![cfg(debug_assertions)]

use super::SSHKDF_KEY_TYPES;
use crate::fips::{assert_fips_status_indicator, FipsServiceStatus};
use crate::kdf::{get_sshkdf_algorithm, sshkdf, SshkdfAlgorithmId, SshkdfKeyType};

macro_rules! sshkdf_api {
    ($name:ident, $id:expr, $expect:path) => {
        #[test]
        fn $name() {
            let algorithm = get_sshkdf_algorithm($id).expect("algorithm supported");

            for key_type in SSHKDF_KEY_TYPES {
                // Longer than every digest, so that the output is extended.
                let mut output = [0u8; 100];

                assert_fips_status_indicator!(
                    sshkdf(
                        algorithm,
                        &[1u8; 36],
                        &[2u8; 32],
                        &[3u8; 32],
                        key_type,
                        &mut output
                    ),
                    $expect
                )
                .expect("derive successful");
            }
        }
    };
}

sshkdf_api!(
    sshkdf_sha1,
    SshkdfAlgorithmId::Sha1ForLegacyUseOnly,
    FipsServiceStatus::Approved
);
sshkdf_api!(
    sshkdf_sha224,
    SshkdfAlgorithmId::Sha224,
    FipsServiceStatus::Approved
);
sshkdf_api!(
    sshkdf_sha256,
    SshkdfAlgorithmId::Sha256,
    FipsServiceStatus::Approved
);
sshkdf_api!(
    sshkdf_sha384,
    SshkdfAlgorithmId::Sha384,
    FipsServiceStatus::Approved
);
sshkdf_api!(
    sshkdf_sha512,
    SshkdfAlgorithmId::Sha512,
    FipsServiceStatus::Approved
);

#[test]
fn sshkdf_rejected_inputs() {
    let algorithm = get_sshkdf_algorithm(SshkdfAlgorithmId::Sha256).expect("algorithm supported");
    let key_type = SshkdfKeyType::EncryptionKeyClientToServer;

    // An empty output is rejected before AWS-LC is called.
    assert_fips_status_indicator!(
        sshkdf(
            algorithm,
            &[1u8; 36],
            &[2u8; 32],
            &[3u8; 32],
            key_type,
            &mut []
        ),
        FipsServiceStatus::Unset
    )
    .expect_err("empty output rejected");

    // The other empty inputs are rejected by AWS-LC.
    let mut output = [0u8; 32];
    assert_fips_status_indicator!(
        sshkdf(
            algorithm,
            &[],
            &[2u8; 32],
            &[3u8; 32],
            key_type,
            &mut output
        ),
        FipsServiceStatus::NonApproved
    )
    .expect_err("empty shared secret rejected");
}
