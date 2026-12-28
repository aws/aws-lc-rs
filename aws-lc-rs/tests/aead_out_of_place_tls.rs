// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

#![forbid(unsafe_code)]

use aws_lc_rs::aead::{
    Aad, Algorithm, Nonce, TlsProtocolId, TlsRecordOpeningKey, TlsRecordSealingKey, AES_128_GCM,
    AES_256_GCM,
};

const KEY: [u8; 32] = [0x42u8; 32];

/// A byte no algorithm here will produce for a whole buffer, so a buffer the cipher
/// never touched is distinguishable from one it filled.
const UNWRITTEN: u8 = 0xAA;

/// The AEAD algorithms and TLS versions `TlsRecordSealingKey` accepts. TLS 1.2 and
/// TLS 1.3 reach different C functions with different nonce handling, so the entry
/// point is exercised over the whole matrix rather than one representative cell.
const MATRIX: [(&Algorithm, TlsProtocolId); 4] = [
    (&AES_128_GCM, TlsProtocolId::TLS12),
    (&AES_128_GCM, TlsProtocolId::TLS13),
    (&AES_256_GCM, TlsProtocolId::TLS12),
    (&AES_256_GCM, TlsProtocolId::TLS13),
];

fn sealing_key(alg: &'static Algorithm, protocol: TlsProtocolId) -> TlsRecordSealingKey {
    TlsRecordSealingKey::new(alg, protocol, &KEY[..alg.key_len()]).unwrap()
}

fn opening_key(alg: &'static Algorithm, protocol: TlsProtocolId) -> TlsRecordOpeningKey {
    TlsRecordOpeningKey::new(alg, protocol, &KEY[..alg.key_len()]).unwrap()
}

fn nonce(counter: u32) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

/// A repeatable, non-uniform byte pattern, so a byte written at the wrong offset shows
/// up as a mismatch rather than being masked by a run of identical bytes.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).expect("i % 251 fits in a u8"))
        .collect()
}

#[test]
fn out_of_place_matches_in_place() {
    for (alg, protocol) in MATRIX {
        for len in [0usize, 1, 17, 1024, 16384] {
            let plaintext = pattern(len);
            let aad = [0x17u8, 0x03, 0x03, 0x40, 0x11];

            let mut in_place = plaintext.clone();
            let expected_tag = sealing_key(alg, protocol)
                .seal_in_place_separate_tag(nonce(1), Aad::from(aad), &mut in_place)
                .unwrap();

            let mut ciphertext = vec![UNWRITTEN; len];
            let mut tag_out = vec![UNWRITTEN; alg.tag_len()];
            sealing_key(alg, protocol)
                .seal_out_of_place_scatter(
                    nonce(1),
                    Aad::from(aad),
                    &plaintext,
                    &mut ciphertext,
                    &[],
                    &mut tag_out,
                )
                .unwrap();

            assert_eq!(ciphertext, in_place, "ciphertext differs at len={len}");
            assert_eq!(tag_out, expected_tag.as_ref(), "tag differs at len={len}");
            assert_eq!(
                plaintext,
                pattern(len),
                "plaintext was mutated at len={len}"
            );
        }
    }
}

#[test]
fn a_sealed_record_decrypts_with_its_inner_content_type() {
    // `extra_in` carries TLS 1.3's inner content-type byte, so it must be encrypted and
    // authenticated rather than copied. Opening the record is what proves it.
    for (alg, protocol) in MATRIX {
        let plaintext = pattern(4096);
        let aad = [0x17u8, 0x03, 0x03, 0x10, 0x11];
        let extra_in = [23u8];

        let mut ciphertext = vec![UNWRITTEN; plaintext.len()];
        let mut extra_and_tag = vec![UNWRITTEN; extra_in.len() + alg.tag_len()];
        sealing_key(alg, protocol)
            .seal_out_of_place_scatter(
                nonce(3),
                Aad::from(aad),
                &plaintext,
                &mut ciphertext,
                &extra_in,
                &mut extra_and_tag,
            )
            .unwrap();

        assert_ne!(
            extra_and_tag[0], extra_in[0],
            "the extra_in byte must be encrypted, not copied"
        );

        let mut record = ciphertext.clone();
        record.extend_from_slice(&extra_and_tag);

        let (in_ciphertext, in_tag) = record.split_at(record.len() - alg.tag_len());
        let mut out = vec![UNWRITTEN; in_ciphertext.len()];
        opening_key(alg, protocol)
            .open_separate_gather(nonce(3), Aad::from(aad), in_ciphertext, in_tag, &mut out)
            .unwrap();
        assert_eq!(out[..plaintext.len()], plaintext[..]);
        assert_eq!(out[plaintext.len()], 23);

        let opened = opening_key(alg, protocol)
            .open_in_place(nonce(3), Aad::from(aad), &mut record)
            .unwrap();

        assert_eq!(&opened[..plaintext.len()], &plaintext[..]);
        assert_eq!(
            opened[plaintext.len()],
            23,
            "the extra_in byte must round-trip through the TLS path"
        );
    }
}

#[test]
fn the_out_of_place_path_shares_the_in_place_nonce_counter() {
    // The TLS constructions require monotonically increasing nonces per key. A caller
    // must not be able to replay a nonce by switching between the in-place and
    // out-of-place entry points, so the two have to advance one shared counter.
    for (alg, protocol) in MATRIX {
        let mut key = sealing_key(alg, protocol);
        let plaintext = pattern(32);

        let mut in_place = plaintext.clone();
        let _tag = key
            .seal_in_place_separate_tag(nonce(5), Aad::empty(), &mut in_place)
            .unwrap();

        let mut ciphertext = vec![UNWRITTEN; plaintext.len()];
        let mut tag_out = vec![UNWRITTEN; alg.tag_len()];
        assert!(
            key.seal_out_of_place_scatter(
                nonce(5),
                Aad::empty(),
                &plaintext,
                &mut ciphertext,
                &[],
                &mut tag_out,
            )
            .is_err(),
            "replaying nonce 5 out-of-place after using it in-place must be refused"
        );

        // Unlike a length mismatch, which is rejected before the AEAD runs, this failure
        // comes from inside EVP_AEAD_CTX_seal_scatter, which scrubs the output buffers on
        // the way out so that a caller ignoring the return value cannot transmit them.
        assert!(
            ciphertext.iter().all(|&b| b == 0),
            "a refused seal must scrub the output buffer"
        );
        assert!(
            tag_out.iter().all(|&b| b == 0),
            "a refused seal must scrub the tag buffer"
        );

        // A higher nonce on the same key is still accepted, so the rejection above was
        // the counter doing its job rather than the key being poisoned.
        key.seal_out_of_place_scatter(
            nonce(6),
            Aad::empty(),
            &plaintext,
            &mut ciphertext,
            &[],
            &mut tag_out,
        )
        .unwrap();
    }
}

#[test]
fn wrong_buffer_lengths_are_refused() {
    let alg = &AES_128_GCM;
    let plaintext = vec![0u8; 64];
    let mut tag = vec![0u8; alg.tag_len()];

    for ciphertext_len in [63usize, 65] {
        let mut ciphertext = vec![0u8; ciphertext_len];
        assert!(
            sealing_key(alg, TlsProtocolId::TLS13)
                .seal_out_of_place_scatter(
                    nonce(1),
                    Aad::empty(),
                    &plaintext,
                    &mut ciphertext,
                    &[],
                    &mut tag
                )
                .is_err(),
            "a {ciphertext_len}-byte buffer for a 64-byte plaintext should be refused"
        );
    }

    let mut ct = vec![0u8; 64];
    for tag_len in [alg.tag_len() - 1, alg.tag_len() + 1] {
        let mut bad_tag = vec![0u8; tag_len];
        assert!(
            sealing_key(alg, TlsProtocolId::TLS13)
                .seal_out_of_place_scatter(
                    nonce(1),
                    Aad::empty(),
                    &plaintext,
                    &mut ct,
                    &[],
                    &mut bad_tag
                )
                .is_err(),
            "a {tag_len}-byte tag buffer should be refused"
        );
    }
}

#[cfg(feature = "alloc")]
#[test]
fn appending_matches_the_scatter_seal() {
    for (alg, protocol) in MATRIX {
        for len in [0usize, 1, 17, 1024, 16384] {
            for extra_in in [&[][..], &[23u8][..]] {
                let plaintext = pattern(len);
                let aad = [0x17u8, 0x03, 0x03, 0x40, 0x11];

                let mut ciphertext = vec![UNWRITTEN; len];
                let mut extra_and_tag = vec![UNWRITTEN; extra_in.len() + alg.tag_len()];
                sealing_key(alg, protocol)
                    .seal_out_of_place_scatter(
                        nonce(1),
                        Aad::from(aad),
                        &plaintext,
                        &mut ciphertext,
                        extra_in,
                        &mut extra_and_tag,
                    )
                    .unwrap();

                // Bytes already in the buffer, as a record header would be.
                let mut out = vec![0x17u8, 0x03, 0x03];
                sealing_key(alg, protocol)
                    .seal_out_of_place_append(
                        nonce(1),
                        Aad::from(aad),
                        &plaintext,
                        extra_in,
                        &mut out,
                    )
                    .unwrap();

                assert_eq!(
                    out[..3],
                    [0x17, 0x03, 0x03],
                    "the prefix changed at len={len}"
                );
                assert_eq!(
                    out[3..3 + len],
                    ciphertext[..],
                    "ciphertext differs at len={len}"
                );
                assert_eq!(
                    out[3 + len..],
                    extra_and_tag[..],
                    "extra ciphertext or tag differs at len={len}"
                );
                assert_eq!(
                    plaintext,
                    pattern(len),
                    "plaintext was mutated at len={len}"
                );

                // A buffer that already has the room, holding bytes of an earlier record,
                // as when records are appended to a reused buffer.
                let mut reused = vec![UNWRITTEN; out.len() + 7];
                reused[..3].copy_from_slice(&[0x17, 0x03, 0x03]);
                reused.truncate(3);
                let capacity = reused.capacity();
                sealing_key(alg, protocol)
                    .seal_out_of_place_append(
                        nonce(1),
                        Aad::from(aad),
                        &plaintext,
                        extra_in,
                        &mut reused,
                    )
                    .unwrap();
                assert_eq!(reused, out, "a reused buffer differs at len={len}");
                assert_eq!(reused.capacity(), capacity, "reallocated at len={len}");
            }
        }
    }
}

#[cfg(feature = "alloc")]
#[test]
fn a_refused_append_leaves_the_output_alone() {
    // The refusal of a replayed nonce comes from inside the AEAD, after it was handed the
    // spare capacity: the length of `out` must not have moved over what it wrote there.
    for (alg, protocol) in MATRIX {
        let mut key = sealing_key(alg, protocol);
        let plaintext = pattern(32);
        let mut out = Vec::new();
        key.seal_out_of_place_append(nonce(5), Aad::empty(), &plaintext, &[], &mut out)
            .unwrap();
        let sealed = out.clone();

        assert!(
            key.seal_out_of_place_append(nonce(5), Aad::empty(), &plaintext, &[], &mut out)
                .is_err(),
            "replaying nonce 5 must be refused"
        );
        assert_eq!(
            out, sealed,
            "a refused append must leave the output as it was"
        );

        // The in-place path advances the same counter.
        let mut in_place = plaintext.clone();
        assert!(
            key.seal_in_place_separate_tag(nonce(5), Aad::empty(), &mut in_place)
                .is_err(),
            "replaying nonce 5 in-place after appending with it must be refused"
        );
        key.seal_out_of_place_append(nonce(6), Aad::empty(), &plaintext, &[], &mut out)
            .unwrap();
        assert_eq!(out.len(), 2 * (plaintext.len() + alg.tag_len()));
    }
}

/// Returns `(ciphertext, tag)`.
fn seal_record(
    alg: &'static Algorithm,
    protocol: TlsProtocolId,
    counter: u32,
    aad: [u8; 5],
    plaintext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut ciphertext = plaintext.to_vec();
    let tag = sealing_key(alg, protocol)
        .seal_in_place_separate_tag(nonce(counter), Aad::from(aad), &mut ciphertext)
        .unwrap();
    (ciphertext, tag.as_ref().to_vec())
}

#[test]
fn opening_out_of_place_matches_in_place() {
    for (alg, protocol) in MATRIX {
        for len in [0usize, 1, 17, 1024, 16384, 16385] {
            let plaintext = pattern(len);
            let aad = [0x17u8, 0x03, 0x03, 0x40, 0x11];
            let (ciphertext, tag) = seal_record(alg, protocol, 1, aad, &plaintext);

            let mut in_place = ciphertext.clone();
            in_place.extend_from_slice(&tag);
            let expected = opening_key(alg, protocol)
                .open_in_place(nonce(1), Aad::from(aad), &mut in_place)
                .unwrap()
                .to_vec();

            let mut out = vec![UNWRITTEN; len];
            opening_key(alg, protocol)
                .open_separate_gather(nonce(1), Aad::from(aad), &ciphertext, &tag, &mut out)
                .unwrap();

            assert_eq!(out, expected, "plaintext differs at len={len}");
            assert_eq!(out, plaintext, "plaintext is wrong at len={len}");
        }
    }
}

#[test]
fn opening_out_of_place_scrubs_the_output_on_a_tampered_tag_or_wrong_nonce() {
    for (alg, protocol) in MATRIX {
        let plaintext = pattern(256);
        let aad = [0x17u8, 0x03, 0x03, 0x01, 0x10];
        let (ciphertext, mut tag) = seal_record(alg, protocol, 7, aad, &plaintext);
        tag[0] ^= 1;

        let mut out = vec![UNWRITTEN; plaintext.len()];
        assert!(
            opening_key(alg, protocol)
                .open_separate_gather(nonce(7), Aad::from(aad), &ciphertext, &tag, &mut out)
                .is_err(),
            "a tampered tag must be refused"
        );
        assert!(
            out.iter().all(|&b| b == 0),
            "a refused open must scrub the output buffer"
        );

        // Restore the tag; a wrong nonce must be refused too.
        tag[0] ^= 1;
        out.fill(UNWRITTEN);
        assert!(opening_key(alg, protocol)
            .open_separate_gather(nonce(8), Aad::from(aad), &ciphertext, &tag, &mut out)
            .is_err());
        assert!(
            out.iter().all(|&b| b == 0),
            "a wrong nonce must scrub the output buffer"
        );
    }
}

#[test]
fn opening_out_of_place_refuses_wrong_buffer_lengths() {
    let alg = &AES_128_GCM;
    let plaintext = pattern(64);
    let aad = [0x17u8, 0x03, 0x03, 0x00, 0x50];
    let (ciphertext, tag) = seal_record(alg, TlsProtocolId::TLS13, 1, aad, &plaintext);

    for out_len in [63usize, 65] {
        let mut out = vec![UNWRITTEN; out_len];
        assert!(
            opening_key(alg, TlsProtocolId::TLS13)
                .open_separate_gather(nonce(1), Aad::from(aad), &ciphertext, &tag, &mut out)
                .is_err(),
            "a {out_len}-byte buffer for a 64-byte ciphertext should be refused"
        );
        assert!(
            out.iter().all(|&b| b == UNWRITTEN),
            "a length mismatch is rejected before the AEAD runs"
        );
    }

    for tag_len in [alg.tag_len() - 1, alg.tag_len() + 1] {
        let mut bad_tag = tag.clone();
        bad_tag.resize(tag_len, 0);
        let mut out = vec![UNWRITTEN; ciphertext.len()];
        assert!(
            opening_key(alg, TlsProtocolId::TLS13)
                .open_separate_gather(nonce(1), Aad::from(aad), &ciphertext, &bad_tag, &mut out)
                .is_err(),
            "a {tag_len}-byte tag should be refused"
        );
        assert!(
            out.iter().all(|&b| b == UNWRITTEN),
            "a tag length mismatch is rejected before the AEAD runs"
        );
    }
}
