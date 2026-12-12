// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![cfg(debug_assertions)]

use crate::digest::{
    Context, SHA1_FOR_LEGACY_USE_ONLY, SHA224, SHA256, SHA384, SHA3_256, SHA3_384, SHA3_512,
    SHA512, SHA512_256,
};
use crate::fips::{assert_fips_status_indicator, FipsServiceStatus};

const TEST_MESSAGE: &str = "test message";

macro_rules! digest_api {
    ($name:ident, $alg:expr, $expect:path) => {
        #[test]
        fn $name() {
            // Regardless of the algorithm you can always construct the context, and the status
            // should will not change.
            let mut context =
                assert_fips_status_indicator!(Context::new($alg), FipsServiceStatus::Unset);

            // AWS-LC digest update API does not set the inidicator API.
            assert_fips_status_indicator!(
                context.update(TEST_MESSAGE.as_bytes()),
                FipsServiceStatus::Unset
            );

            // Finish API expected to set the service indicator.
            let _digest = assert_fips_status_indicator!(context.finish(), $expect);
        }
    };
}

digest_api!(sha1, &SHA1_FOR_LEGACY_USE_ONLY, FipsServiceStatus::Approved);
digest_api!(sha224, &SHA224, FipsServiceStatus::Approved);
digest_api!(sha256, &SHA256, FipsServiceStatus::Approved);
digest_api!(sha384, &SHA384, FipsServiceStatus::Approved);
digest_api!(sha512, &SHA512, FipsServiceStatus::Approved);
digest_api!(sha512_256, &SHA512_256, FipsServiceStatus::Approved);
digest_api!(sha3_256, &SHA3_256, FipsServiceStatus::Approved);
digest_api!(sha3_384, &SHA3_384, FipsServiceStatus::Approved);
digest_api!(sha3_512, &SHA3_512, FipsServiceStatus::Approved);

#[cfg(feature = "unstable")]
mod shake {
    use crate::fips::{assert_fips_status_indicator, FipsServiceStatus};
    use crate::unstable::digest::{shake128, shake256, Shake128, Shake256};

    use super::TEST_MESSAGE;

    macro_rules! shake_api {
        ($name:ident, $ctx:ident, $one_shot:ident) => {
            #[test]
            fn $name() {
                let mut out = [0u8; 64];

                // The one-shot function finalizes with `EVP_DigestFinalXOF`, which sets the
                // service indicator.
                assert_fips_status_indicator!(
                    $one_shot(TEST_MESSAGE.as_bytes(), &mut out),
                    FipsServiceStatus::Approved
                );

                let mut ctx = assert_fips_status_indicator!($ctx::new(), FipsServiceStatus::Unset);
                assert_fips_status_indicator!(
                    ctx.update(TEST_MESSAGE.as_bytes()),
                    FipsServiceStatus::Unset
                );
                let reader_ctx = ctx.clone();
                assert_fips_status_indicator!(ctx.finish(&mut out), FipsServiceStatus::Approved);

                // AWS-LC does not set the service indicator for incremental squeezing.
                let mut reader = reader_ctx.finalize_xof();
                assert_fips_status_indicator!(
                    reader.squeeze(&mut out),
                    FipsServiceStatus::NonApproved
                );
            }
        };
    }

    shake_api!(shake128_api, Shake128, shake128);
    shake_api!(shake256_api, Shake256, shake256);
}
