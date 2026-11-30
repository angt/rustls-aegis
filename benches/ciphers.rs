//! Record seal/open throughput at the AEAD layer, for every AEGIS suite.
//!
//! Only AEGIS is measured: rustls 0.23 cannot build an `AeadKey` of an
//! arbitrary length, and the backend suites would need their own key sizes.

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
compile_error!(
    "this benchmark calls `default_provider()`; enable the `aws-lc-rs` or `ring` feature"
);

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundChunks,
    OutboundPlainMessage,
};
use rustls::{ContentType, ProtocolVersion};
use rustls::{SupportedCipherSuite, Tls13CipherSuite};
use std::time::Duration;

const RECORD_SIZE: usize = 16 * 1024;
const RECORDS: u64 = 64;

fn suites() -> Vec<SupportedCipherSuite> {
    rustls_aegis::ALL_AEGIS_CIPHER_SUITES.to_vec()
}

/// Build an encrypter/decrypter pair with dummy key material.
fn pair(
    suite: &'static Tls13CipherSuite,
) -> (Box<dyn MessageEncrypter>, Box<dyn MessageDecrypter>) {
    let iv = Iv::new(&vec![0xa5; suite.aead_alg.iv_len()]).unwrap();
    // `AeadKey` is not `Clone`, so build one key per direction. 0.23 has no
    // public constructor for a key of a given length, so use the 32-byte one;
    // the AEGIS layer slices what it needs.
    let key = || AeadKey::from([0x5a; 32]);
    (
        suite.aead_alg.encrypter(key(), iv.clone()),
        suite.aead_alg.decrypter(key(), iv),
    )
}

fn plaintext(payload: &[u8]) -> OutboundPlainMessage<'_> {
    OutboundPlainMessage {
        typ: ContentType::ApplicationData,
        version: ProtocolVersion::TLSv1_2,
        payload: OutboundChunks::Single(payload),
    }
}

fn bench_records(c: &mut Criterion) {
    let data = vec![0x42u8; RECORD_SIZE];
    let mut group = c.benchmark_group("records");
    group.throughput(Throughput::Bytes((RECORD_SIZE as u64) * RECORDS));
    group.sample_size(30);
    group.measurement_time(Duration::from_secs(10));

    for suite in suites() {
        let tls13 = suite.tls13().expect("AEGIS suites are TLS 1.3 only");
        let name = format!("{:?}", tls13.common.suite);

        // aws-lc's TLS sealing keys enforce a monotonic nonce counter, so each
        // batch starts from a freshly built encrypter.
        group.bench_function(format!("{name}/seal"), |b| {
            b.iter_batched(
                || pair(tls13).0,
                |mut enc| {
                    for seq in 0..RECORDS {
                        enc.encrypt(plaintext(&data), seq).unwrap();
                    }
                },
                BatchSize::PerIteration,
            );
        });

        // Seal a batch of records up front; each iteration replays it.
        let mut enc = pair(tls13).0;
        let mut sealed = Vec::with_capacity(RECORDS as usize);
        for seq in 0..RECORDS {
            let mut wire = enc.encrypt(plaintext(&data), seq).unwrap().encode();
            wire.drain(..5);
            sealed.push(wire);
        }

        group.bench_function(format!("{name}/open"), |b| {
            b.iter_batched(
                || (pair(tls13).1, sealed.clone()),
                |(mut dec, records)| {
                    for (seq, mut body) in records.into_iter().enumerate() {
                        let record = InboundOpaqueMessage::new(
                            ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_2,
                            &mut body,
                        );
                        dec.decrypt(record, seq as u64).unwrap();
                    }
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_records);
criterion_main!(benches);
