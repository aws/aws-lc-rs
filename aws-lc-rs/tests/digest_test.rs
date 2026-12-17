// Copyright 2015-2017 Brian Smith.
// SPDX-License-Identifier: ISC
// Modifications copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

use aws_lc_rs::{digest, test, test_file};

/// Test vectors from `BoringSSL`, `Go`, and other sources.
#[test]
fn digest_misc() {
    run_digest_misc_test(test_file!("data/digest_tests.txt"));
}

/// Keccak-256 cross-check vectors computed with an implementation unrelated to
/// AWS-LC, including the well-known Ethereum constants.
#[cfg(all(feature = "unstable", not(feature = "fips")))]
#[test]
fn digest_misc_keccak256() {
    run_digest_misc_test(test_file!("data/keccak256_tests.txt"));
}

fn run_digest_misc_test(test_file: test::File) {
    test::run(test_file, |section, test_case| {
        assert_eq!(section, "");
        let digest_alg = test_case.consume_digest_alg("Hash").unwrap();
        let input = test_case.consume_bytes("Input");
        let repeat = test_case.consume_usize("Repeat");
        let expected = test_case.consume_bytes("Output");

        let mut ctx = digest::Context::new(digest_alg);
        let mut data = Vec::new();
        for _ in 0..repeat {
            ctx.update(&input);
            data.extend(&input);
        }
        let actual_from_chunks = ctx.finish();
        assert_eq!(&expected, &actual_from_chunks.as_ref());

        let actual_from_one_shot = digest::digest(digest_alg, &data);
        assert_eq!(&expected, &actual_from_one_shot.as_ref());

        Ok(())
    });
}

mod digest_shavs {
    use aws_lc_rs::{digest, test};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TestType {
        Fips202,
        Fips180_4,
        /// A known-answer test file that carries no `[L = ...]` section
        /// header, as the AWS-LC Keccak-256 vector files do.
        #[cfg(all(feature = "unstable", not(feature = "fips")))]
        NoSection,
    }

    fn run_known_answer_test(
        digest_alg: &'static digest::Algorithm,
        test_file: test::File,
        test_type: TestType,
    ) {
        let section_name = &match test_type {
            TestType::Fips180_4 => format!("L = {}", digest_alg.output_len),
            TestType::Fips202 => format!("L = {}", 8 * digest_alg.output_len),
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            TestType::NoSection => String::new(),
        };
        test::run(test_file, |section, test_case| {
            assert_eq!(section_name, section);
            let len_bits = test_case.consume_usize("Len");

            let mut msg = test_case.consume_bytes("Msg");
            // The "msg" field contains the dummy value "00" when the
            // length is zero.
            if len_bits == 0 {
                assert_eq!(msg, &[0u8]);
                msg.clear();
            }
            assert_eq!(msg.len().checked_mul(8).unwrap(), len_bits);
            let expected = test_case.consume_bytes("MD");
            let actual = digest::digest(digest_alg, &msg);
            assert_eq!(&expected, &actual.as_ref());

            Ok(())
        });
    }

    macro_rules! shavs_tests {
        ( $file_name:ident, $algorithm_name:ident, $test_type:expr ) => {
            #[allow(non_snake_case)]
            mod $algorithm_name {
                use super::{
                    run_known_answer_test, run_monte_carlo_fips_180_4_test,
                    run_monte_carlo_fips_202_test, TestType,
                };
                use aws_lc_rs::{digest, test_file};

                #[test]
                fn short_msg_known_answer_test() {
                    run_known_answer_test(
                        &digest::$algorithm_name,
                        test_file!(concat!(
                            "../third_party/NIST/SHAVS/",
                            stringify!($file_name),
                            "ShortMsg.rsp"
                        )),
                        $test_type,
                    );
                }
                #[test]
                fn long_msg_known_answer_test() {
                    run_known_answer_test(
                        &digest::$algorithm_name,
                        test_file!(concat!(
                            "../third_party/NIST/SHAVS/",
                            stringify!($file_name),
                            "LongMsg.rsp"
                        )),
                        $test_type,
                    );
                }

                #[test]
                fn monte_carlo_test() {
                    if $test_type == TestType::Fips180_4 {
                        run_monte_carlo_fips_180_4_test(
                            &digest::$algorithm_name,
                            test_file!(concat!(
                                "../third_party/NIST/SHAVS/",
                                stringify!($file_name),
                                "Monte.rsp"
                            )),
                        );
                    } else {
                        run_monte_carlo_fips_202_test(
                            &digest::$algorithm_name,
                            test_file!(concat!(
                                "../third_party/NIST/SHAVS/",
                                stringify!($file_name),
                                "Monte.rsp"
                            )),
                        );
                    }
                }
            }
        };
    }

    #[allow(clippy::cast_sign_loss)]
    fn run_monte_carlo_fips_180_4_test(
        digest_alg: &'static digest::Algorithm,
        test_file: test::File,
    ) {
        let section_name = format!("L = {}", digest_alg.output_len);

        let mut expected_count: isize = -1;
        let mut seed = Vec::with_capacity(digest_alg.output_len);

        test::run(test_file, |section, test_case| {
            assert_eq!(section_name, section);

            if expected_count == -1 {
                seed.extend(test_case.consume_bytes("Seed"));
                expected_count = 0;
                return Ok(());
            }

            assert!(expected_count >= 0);
            let actual_count = test_case.consume_usize("COUNT");
            assert_eq!(expected_count as usize, actual_count);
            expected_count += 1;

            let expected_md = test_case.consume_bytes("MD");

            let mut mds = Vec::with_capacity(4);
            mds.push(seed.clone());
            mds.push(seed.clone());
            mds.push(seed.clone());
            for _ in 0..1000 {
                let mut ctx = digest::Context::new(digest_alg);
                ctx.update(&mds[0]);
                ctx.update(&mds[1]);
                ctx.update(&mds[2]);
                let md_i = ctx.finish();
                #[allow(let_underscore_drop)]
                let _: Vec<u8> = mds.remove(0);
                mds.push(Vec::from(md_i.as_ref()));
            }
            let md_j = mds.last().unwrap();
            assert_eq!(&expected_md, md_j);
            seed.clone_from(md_j);

            Ok(())
        });

        assert_eq!(expected_count, 100);
    }

    #[allow(clippy::cast_sign_loss)]
    fn run_monte_carlo_fips_202_test(
        digest_alg: &'static digest::Algorithm,
        test_file: test::File,
    ) {
        let section_name = format!("L = {}", 8 * digest_alg.output_len);

        let mut expected_count: isize = -1;
        let mut seed = Vec::with_capacity(digest_alg.output_len);

        test::run(test_file, |section, test_case| {
            assert_eq!(section_name, section);

            if expected_count == -1 {
                seed.extend(test_case.consume_bytes("Seed"));
                expected_count = 0;
                return Ok(());
            }

            assert!(expected_count >= 0);
            let actual_count = test_case.consume_usize("COUNT");
            assert_eq!(expected_count as usize, actual_count);
            expected_count += 1;

            let expected_md = test_case.consume_bytes("MD");

            let mut prev_md = seed.clone();
            for _ in 0..1000 {
                let mut ctx = digest::Context::new(digest_alg);
                ctx.update(&prev_md);
                prev_md = Vec::from(ctx.finish().as_ref());
            }

            assert_eq!(&expected_md, &prev_md);
            seed = prev_md;

            Ok(())
        });

        assert_eq!(expected_count, 100);
    }

    shavs_tests!(SHA1, SHA1_FOR_LEGACY_USE_ONLY, TestType::Fips180_4);
    shavs_tests!(SHA224, SHA224, TestType::Fips180_4);
    shavs_tests!(SHA256, SHA256, TestType::Fips180_4);
    shavs_tests!(SHA384, SHA384, TestType::Fips180_4);
    shavs_tests!(SHA512, SHA512, TestType::Fips180_4);
    shavs_tests!(SHA3_256, SHA3_256, TestType::Fips202);
    shavs_tests!(SHA3_384, SHA3_384, TestType::Fips202);
    shavs_tests!(SHA3_512, SHA3_512, TestType::Fips202);

    /// Keccak-256 known-answer tests. These vectors come from AWS-LC rather
    /// than from NIST, because NIST publishes none for Keccak-256: it is not a
    /// FIPS 202 algorithm. They also ship no Monte Carlo file, so
    /// `shavs_tests!` cannot be reused for them.
    #[cfg(all(feature = "unstable", not(feature = "fips")))]
    mod keccak256 {
        use super::{run_known_answer_test, TestType};
        use aws_lc_rs::test_file;
        use aws_lc_rs::unstable::digest::KECCAK256;

        #[test]
        fn short_msg_known_answer_test() {
            run_known_answer_test(
                &KECCAK256,
                test_file!("data/keccak256_short_msg.txt"),
                TestType::NoSection,
            );
        }

        #[test]
        fn long_msg_known_answer_test() {
            run_known_answer_test(
                &KECCAK256,
                test_file!("data/keccak256_long_msg.txt"),
                TestType::NoSection,
            );
        }
    }
}

/// Test some ways in which `Context::update` and/or `Context::finish`
/// could go wrong by testing every combination of updating three inputs
/// that vary from zero bytes to one byte larger than the block length.
///
/// These are not run in dev (debug) builds because they are too slow.
macro_rules! test_i_u_f {
    ( $test_name:ident, $alg:expr) => {
        #[cfg(not(debug_assertions))]
        #[cfg(not(disable_slow_tests))]
        // TODO: Get this working on WebAssembly
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn $test_name() {
            let mut input = [0; (digest::MAX_BLOCK_LEN + 1) * 3];
            let max = $alg.block_len + 1;
            for i in 0..(max * 3) {
                input[i] = (i & 0xff) as u8;
            }

            for i in 0..max {
                for j in 0..max {
                    for k in 0..max {
                        let part1 = &input[..i];
                        let part2 = &input[i..(i + j)];
                        let part3 = &input[(i + j)..(i + j + k)];

                        let mut ctx = digest::Context::new(&$alg);
                        ctx.update(part1);
                        ctx.update(part2);
                        ctx.update(part3);
                        let i_u_f = ctx.finish();

                        let one_shot = digest::digest(&$alg, &input[..(i + j + k)]);

                        assert_eq!(i_u_f.as_ref(), one_shot.as_ref());
                    }
                }
            }
        }
    };
}
test_i_u_f!(digest_test_i_u_f_sha1, digest::SHA1_FOR_LEGACY_USE_ONLY);
test_i_u_f!(digest_test_i_u_f_sha224, digest::SHA224);
test_i_u_f!(digest_test_i_u_f_sha256, digest::SHA256);
test_i_u_f!(digest_test_i_u_f_sha384, digest::SHA384);
test_i_u_f!(digest_test_i_u_f_sha512, digest::SHA512);

/// See <https://bugzilla.mozilla.org/show_bug.cgi?id=610162/>. This tests the
/// calculation of 8GB of the byte 123.
///
/// You can verify the expected values in many ways. One way is
/// `python ~/p/write_big.py`, where `write_big.py` is:
///
/// ```python
/// chunk = bytearray([123] * (16 * 1024))
/// with open('tempfile', 'w') as f:
/// for i in xrange(0, 8 * 1024 * 1024 * 1024, len(chunk)):
///     f.write(chunk)
/// ```
/// Then:
///
/// ```sh
/// sha1sum -b tempfile
/// sha224sum -b tempfile
/// sha256sum -b tempfile
/// sha384sum -b tempfile
/// sha512sum -b tempfile
/// ```
///
/// This is not run in dev (debug) builds because it is too slow.
macro_rules! test_large_digest {
    ( $test_name:ident, $alg:expr, $len:expr, $expected:expr) => {
        // TODO: get this working on WebAssembly.
        #[cfg(not(debug_assertions))]
        #[cfg(not(disable_slow_tests))]
        #[cfg(not(target_arch = "wasm32"))]
        #[test]
        fn $test_name() {
            let chunk = vec![123u8; 16 * 1024];
            let chunk_len = chunk.len() as u64;
            let mut ctx = digest::Context::new(&$alg);
            let mut hashed = 0u64;
            loop {
                ctx.update(&chunk);
                hashed += chunk_len;
                if hashed >= 8u64 * 1024 * 1024 * 1024 {
                    break;
                }
            }
            let calculated = ctx.finish();
            let expected: [u8; $len] = $expected;
            assert_eq!(&expected[..], calculated.as_ref());
        }
    };
}

// XXX: This test is too slow on Android ARM.
#[cfg(any(not(target_os = "android"), not(target_arch = "arm")))]
test_large_digest!(
    digest_test_large_digest_sha1,
    digest::SHA1_FOR_LEGACY_USE_ONLY,
    160 / 8,
    [
        0xCA, 0xC3, 0x4C, 0x31, 0x90, 0x5B, 0xDE, 0x3B, 0xE4, 0x0D, 0x46, 0x6D, 0x70, 0x76, 0xAD,
        0x65, 0x3C, 0x20, 0xE4, 0xBD
    ]
);
test_large_digest!(
    digest_test_large_digest_sha224,
    digest::SHA224,
    224 / 8,
    [
        0xC2, 0x58, 0x05, 0x9f, 0xa8, 0x03, 0x85, 0xeb, 0xf9, 0xf7, 0x3d, 0x01, 0xfe, 0x94, 0x36,
        0xd9, 0x62, 0xc4, 0x9a, 0xeb, 0x2c, 0xd0, 0x7e, 0x21, 0x1e, 0xe1, 0x05, 0x55
    ]
);
test_large_digest!(
    digest_test_large_digest_sha256,
    digest::SHA256,
    256 / 8,
    [
        0x8D, 0xD1, 0x6D, 0xD8, 0xB2, 0x5A, 0x29, 0xCB, 0x7F, 0xB9, 0xAE, 0x86, 0x72, 0xE9, 0xCE,
        0xD6, 0x65, 0x4C, 0xB6, 0xC3, 0x5C, 0x58, 0x21, 0xA7, 0x07, 0x97, 0xC5, 0xDD, 0xAE, 0x5C,
        0x68, 0xBD
    ]
);
test_large_digest!(
    digest_test_large_digest_sha384,
    digest::SHA384,
    384 / 8,
    [
        0x3D, 0xFE, 0xC1, 0xA9, 0xD0, 0x9F, 0x08, 0xD5, 0xBB, 0xE8, 0x7C, 0x9E, 0xE0, 0x0A, 0x87,
        0x0E, 0xB0, 0xEA, 0x8E, 0xEA, 0xDB, 0x82, 0x36, 0xAE, 0x74, 0xCF, 0x9F, 0xDC, 0x86, 0x1C,
        0xE3, 0xE9, 0xB0, 0x68, 0xCD, 0x19, 0x3E, 0x39, 0x90, 0x02, 0xE1, 0x58, 0x5D, 0x66, 0xC4,
        0x55, 0x11, 0x9B
    ]
);
test_large_digest!(
    digest_test_large_digest_sha512,
    digest::SHA512,
    512 / 8,
    [
        0xFC, 0x8A, 0x98, 0x20, 0xFC, 0x82, 0xD8, 0x55, 0xF8, 0xFF, 0x2F, 0x6E, 0xAE, 0x41, 0x60,
        0x04, 0x08, 0xE9, 0x49, 0xD7, 0xCD, 0x1A, 0xED, 0x22, 0xEB, 0x55, 0xE1, 0xFD, 0x80, 0x50,
        0x3B, 0x01, 0x2F, 0xC6, 0xF4, 0x33, 0x86, 0xFB, 0x60, 0x75, 0x2D, 0xA5, 0xA9, 0x93, 0xE7,
        0x00, 0x45, 0xA8, 0x49, 0x1A, 0x6B, 0xEC, 0x9C, 0x98, 0xC8, 0x19, 0xA6, 0xA9, 0x88, 0x3E,
        0x2F, 0x09, 0xB9, 0x9A
    ]
);

// TODO: test_large_digest!(digest_test_large_digest_sha512_256,
//                            digest::SHA512_256, 256 / 8, [ ... ]);

#[test]
fn test_fmt_algorithm() {
    assert_eq!("SHA1", &format!("{:?}", digest::SHA1_FOR_LEGACY_USE_ONLY));
    assert_eq!("SHA224", &format!("{:?}", digest::SHA224));
    assert_eq!("SHA256", &format!("{:?}", digest::SHA256));
    assert_eq!("SHA384", &format!("{:?}", digest::SHA384));
    assert_eq!("SHA512", &format!("{:?}", digest::SHA512));
    assert_eq!("SHA512_256", &format!("{:?}", digest::SHA512_256));
    #[cfg(all(feature = "unstable", not(feature = "fips")))]
    assert_eq!(
        "KECCAK256",
        &format!("{:?}", aws_lc_rs::unstable::digest::KECCAK256)
    );
}

#[test]
fn digest_test_fmt() {
    assert_eq!(
        "SHA1:b7e23ec29af22b0b4e41da31e868d57226121c84",
        &format!(
            "{:?}",
            digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b"hello, world")
        )
    );
    assert_eq!(
        "SHA224:6e1a93e32fb44081a401f3db3ef2e6e108b7bbeeb5705afdaf01fb27",
        &format!("{:?}", digest::digest(&digest::SHA224, b"hello, world"))
    );
    assert_eq!(
        "SHA256:09ca7e4eaa6e8ae9c7d261167129184883644d\
         07dfba7cbfbc4c8a2e08360d5b",
        &format!("{:?}", digest::digest(&digest::SHA256, b"hello, world"))
    );
    assert_eq!(
        "SHA384:1fcdb6059ce05172a26bbe2a3ccc88ed5a8cd5\
         fc53edfd9053304d429296a6da23b1cd9e5c9ed3bb34f0\
         0418a70cdb7e",
        &format!("{:?}", digest::digest(&digest::SHA384, b"hello, world"))
    );
    assert_eq!(
        "SHA512:8710339dcb6814d0d9d2290ef422285c9322b7\
         163951f9a0ca8f883d3305286f44139aa374848e4174f5\
         aada663027e4548637b6d19894aec4fb6c46a139fbf9",
        &format!("{:?}", digest::digest(&digest::SHA512, b"hello, world"))
    );

    assert_eq!(
        "SHA512_256:11f2c88c04f0a9c3d0970894ad2472505e\
         0bc6e8c7ec46b5211cd1fa3e253e62",
        &format!("{:?}", digest::digest(&digest::SHA512_256, b"hello, world"))
    );

    #[cfg(all(feature = "unstable", not(feature = "fips")))]
    assert_eq!(
        "KECCAK256:29bf7021020ea89dbd91ef52022b5a654b\
         55ed418c9e7aba71ef3b43a51669f2",
        &format!(
            "{:?}",
            digest::digest(&aws_lc_rs::unstable::digest::KECCAK256, b"hello, world")
        )
    );
}

#[cfg(feature = "unstable")]
mod shake {
    use aws_lc_rs::unstable::digest::{
        shake128, shake256, Shake128, Shake256, ShakeReader, SHAKE128_BLOCK_LEN, SHAKE256_BLOCK_LEN,
    };
    use aws_lc_rs::{test, test_file};

    /// Runs the NIST CAVP `VariableOut` vectors through the one-shot function, the
    /// single-call `finish`, and the incremental reader squeezing in several chunk sizes.
    fn run_variable_out_test(
        test_file: test::File,
        one_shot: fn(&[u8], &mut [u8]),
        finish: fn(&[u8], &mut [u8]),
        reader: fn(&[u8]) -> ShakeReader,
    ) {
        test::run(test_file, |section, test_case| {
            assert_eq!(section, "");
            let out_len_bits = test_case.consume_usize("Outputlen");
            let msg = test_case.consume_bytes("Msg");
            let expected = test_case.consume_bytes("MD");
            assert_eq!(out_len_bits % 8, 0);
            assert_eq!(expected.len(), out_len_bits / 8);

            let mut actual = vec![0u8; expected.len()];
            one_shot(&msg, &mut actual);
            assert_eq!(expected, actual);

            let mut actual = vec![0u8; expected.len()];
            finish(&msg, &mut actual);
            assert_eq!(expected, actual);

            for chunk_len in [1, 7, 32, expected.len()] {
                let mut r = reader(&msg);
                let mut actual = vec![0u8; expected.len()];
                for chunk in actual.chunks_mut(chunk_len) {
                    r.squeeze(chunk);
                }
                assert_eq!(expected, actual, "chunk_len = {chunk_len}");
            }

            Ok(())
        });
    }

    #[test]
    fn shake128_variable_out_known_answer_test() {
        run_variable_out_test(
            test_file!("data/shake128_variable_out.txt"),
            shake128,
            |msg, out| {
                let mut ctx = Shake128::new();
                ctx.update(msg);
                ctx.finish(out);
            },
            |msg| {
                let mut ctx = Shake128::default();
                ctx.update(msg);
                ctx.finalize_xof()
            },
        );
    }

    #[test]
    fn shake256_variable_out_known_answer_test() {
        run_variable_out_test(
            test_file!("data/shake256_variable_out.txt"),
            shake256,
            |msg, out| {
                let mut ctx = Shake256::new();
                ctx.update(msg);
                ctx.finish(out);
            },
            |msg| {
                let mut ctx = Shake256::default();
                ctx.update(msg);
                ctx.finalize_xof()
            },
        );
    }

    macro_rules! shake_consistency_tests {
        ($mod_name:ident, $ctx:ident, $one_shot:ident, $block_len:ident) => {
            mod $mod_name {
                use super::*;

                fn input(len: usize) -> Vec<u8> {
                    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
                }

                /// Absorbing in uneven pieces around the rate boundary matches the one-shot.
                #[test]
                fn update_splits() {
                    let msg = input(3 * $block_len + 5);
                    let mut expected = [0u8; 2 * $block_len + 3];
                    $one_shot(&msg, &mut expected);

                    for split in [0, 1, $block_len - 1, $block_len, $block_len + 1, msg.len()] {
                        let mut ctx = $ctx::new();
                        ctx.update(&msg[..split]);
                        ctx.update(&[]);
                        ctx.update(&msg[split..]);
                        let mut actual = [0u8; 2 * $block_len + 3];
                        ctx.finish(&mut actual);
                        assert_eq!(expected, actual, "split = {split}");
                    }
                }

                /// Squeezing across rate boundaries, including empty squeezes, continues
                /// the same output stream as one long output.
                #[test]
                fn squeeze_stream() {
                    let msg = input(42);
                    let mut expected = [0u8; 4 * $block_len];
                    $one_shot(&msg, &mut expected);

                    let mut ctx = $ctx::new();
                    ctx.update(&msg);
                    let mut reader = ctx.finalize_xof();
                    let mut actual = [0u8; 4 * $block_len];
                    let mut offset = 0;
                    for len in [0, 1, $block_len - 1, 0, $block_len, $block_len + 1] {
                        reader.squeeze(&mut actual[offset..offset + len]);
                        offset += len;
                    }
                    reader.squeeze(&mut actual[offset..]);
                    assert_eq!(expected, actual);
                }

                /// A prefix of a longer output equals a shorter output.
                #[test]
                fn output_prefix() {
                    let mut long = [0u8; 3 * $block_len];
                    $one_shot(b"prefix", &mut long);
                    for len in [0, 1, 31, $block_len, $block_len + 1] {
                        let mut short = vec![0u8; len];
                        $one_shot(b"prefix", &mut short);
                        assert_eq!(&long[..len], &short[..]);
                    }
                }

                /// Clones of the absorbing context and of the reader continue independently.
                #[test]
                fn clone() {
                    let mut ctx = $ctx::new();
                    ctx.update(b"hello, ");
                    let mut ctx_clone = ctx.clone();
                    ctx.update(b"world");
                    ctx_clone.update(b"world");

                    let mut reader = ctx.finalize_xof();
                    let mut first = [0u8; 10];
                    reader.squeeze(&mut first);
                    let mut reader_clone = reader.clone();

                    let mut rest = [0u8; 50];
                    let mut rest_clone = [0u8; 50];
                    reader.squeeze(&mut rest);
                    reader_clone.squeeze(&mut rest_clone);
                    assert_eq!(rest, rest_clone);

                    let mut from_clone = [0u8; 60];
                    ctx_clone.finish(&mut from_clone);
                    assert_eq!(&from_clone[..10], &first);
                    assert_eq!(&from_clone[10..], &rest);
                }

                #[test]
                fn debug() {
                    let ctx = $ctx::new();
                    assert_eq!(format!("{ctx:?}"), concat!(stringify!($ctx), " { .. }"));
                    assert!(format!("{:?}", ctx.finalize_xof()).starts_with("ShakeReader"));
                }
            }
        };
    }

    shake_consistency_tests!(shake128_consistency, Shake128, shake128, SHAKE128_BLOCK_LEN);
    shake_consistency_tests!(shake256_consistency, Shake256, shake256, SHAKE256_BLOCK_LEN);

    /// Values computed independently of AWS-LC (Python's `hashlib`), several spanning more
    /// than one rate block of output. The `0xa3` vectors are the NIST FIPS 202 examples.
    #[test]
    fn long_output_known_answers() {
        fn check(f: fn(&[u8], &mut [u8]), msg: &[u8], out_len: usize, expected_tail: &str) {
            let expected_tail = test::from_hex(expected_tail).unwrap();
            let mut out = vec![0u8; out_len];
            f(msg, &mut out);
            assert_eq!(&out[out_len - expected_tail.len()..], &expected_tail[..]);
        }
        check(
            shake128,
            b"",
            256,
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619",
        );
        check(
            shake256,
            b"",
            64,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f\
             d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
        );
        // The 1600-bit message of repeated 0xa3 bytes, 4096 bits of output.
        let msg = [0xa3u8; 200];
        check(
            shake128,
            &msg,
            512,
            "44c9fb359fd56ac0a9a75a743cff6862f17d7259ab075216c0699511643b6439",
        );
        check(
            shake256,
            &msg,
            512,
            "6a1a9d7846436e4dca5728b6f760eef0ca92bf0be5615e96959d767197a0beeb",
        );
    }
}
