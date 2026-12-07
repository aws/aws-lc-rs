// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! Appending one sealed TLS 1.3 AES-128-GCM record to a buffer, as a TLS library does:
//! into space zero-filled first for `seal_out_of_place_scatter`, or into the spare
//! capacity with `seal_out_of_place_append`.

use aws_lc_rs::aead::{Aad, Nonce, TlsProtocolId, TlsRecordSealingKey, AES_128_GCM};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use std::hint::black_box;

/// The record header, which is also the AAD.
const HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x00];
/// The inner content type, sealed after the plaintext.
const CONTENT_TYPE: [u8; 1] = [0x17];

fn sealing_key() -> TlsRecordSealingKey {
    TlsRecordSealingKey::new(&AES_128_GCM, TlsProtocolId::TLS13, &[0x42; 16]).unwrap()
}

/// The TLS 1.3 keys refuse a sequence number that does not increase.
fn nonce(seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn bench_tls13_seal(c: &mut Criterion) {
    let mut group = c.benchmark_group("tls13-aes-128-gcm-record");
    for len in [64usize, 1024, 16384] {
        let plaintext = vec![0x5au8; len];
        let record_len = HEADER.len() + len + CONTENT_TYPE.len() + AES_128_GCM.tag_len();
        let mut out = Vec::with_capacity(record_len);
        group.throughput(Throughput::Bytes(len as u64));

        let (mut key, mut seq) = (sealing_key(), 0);
        group.bench_function(BenchmarkId::new("zero-filled", len), |b| {
            b.iter(|| {
                out.clear();
                out.extend_from_slice(&HEADER);
                out.resize(record_len, 0);
                let (ciphertext, extra_and_tag) = out[HEADER.len()..].split_at_mut(len);
                key.seal_out_of_place_scatter(
                    nonce(seq),
                    Aad::from(HEADER),
                    &plaintext,
                    ciphertext,
                    &CONTENT_TYPE,
                    extra_and_tag,
                )
                .unwrap();
                seq += 1;
                black_box(&out);
            });
        });

        let (mut key, mut seq) = (sealing_key(), 0);
        group.bench_function(BenchmarkId::new("appended", len), |b| {
            b.iter(|| {
                out.clear();
                out.extend_from_slice(&HEADER);
                key.seal_out_of_place_append(
                    nonce(seq),
                    Aad::from(HEADER),
                    &plaintext,
                    &CONTENT_TYPE,
                    &mut out,
                )
                .unwrap();
                seq += 1;
                black_box(&out);
            });
        });
    }
}

criterion_group!(benches, bench_tls13_seal);
criterion_main!(benches);
