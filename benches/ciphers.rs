//! Record seal/open throughput at the AEAD layer, for every suite the provider
//! offers. The AEGIS suites come first because `provider` prioritises them.

#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
compile_error!(
    "this benchmark calls `default_provider()`; enable the `aws-lc-rs` or `ring` feature"
);

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use rustls::Tls13CipherSuite;
use rustls::crypto::cipher::{
    AeadKey, EncodableVersion, InboundOpaque, Iv, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter,
};
use rustls::enums::{ContentType, ProtocolVersion};
use std::time::Duration;

const RECORD_SIZE: usize = 16 * 1024;
const RECORDS: u64 = 64;

fn suites() -> Vec<&'static Tls13CipherSuite> {
    rustls_aegis::default_provider()
        .tls13_cipher_suites
        .iter()
        .copied()
        .collect()
}

/// Build an encrypter/decrypter pair with dummy key material.
fn pair(suite: &'static Tls13CipherSuite) -> (Box<dyn RecordEncrypter>, Box<dyn RecordDecrypter>) {
    let iv = Iv::new(&vec![0xa5; suite.aead_alg.iv_len()]).unwrap();
    // `AeadKey` is not `Clone`, so build one key per direction.
    let key = || match suite.aead_alg.key_len() {
        16 => AeadKey::from([0x5a; 16]),
        32 => AeadKey::from([0x5a; 32]),
        n => panic!("unexpected key length {n}"),
    };
    (
        suite.aead_alg.encrypter(key(), iv.clone()),
        suite.aead_alg.decrypter(key(), iv),
    )
}

fn version() -> EncodableVersion {
    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2)
}

fn bench_records(c: &mut Criterion) {
    let plaintext = vec![0x42u8; RECORD_SIZE];
    let mut group = c.benchmark_group("records");
    group.throughput(Throughput::Bytes((RECORD_SIZE as u64) * RECORDS));
    group.sample_size(30);
    group.measurement_time(Duration::from_secs(10));

    for suite in suites() {
        let name = format!("{:?}", suite.common.suite);

        // aws-lc's TLS sealing keys enforce a monotonic nonce counter, so each
        // batch starts from a freshly built encrypter.
        group.bench_function(format!("{name}/seal"), |b| {
            b.iter_batched(
                || (pair(suite).0, Vec::with_capacity(RECORD_SIZE + 64)),
                |(mut enc, mut out)| {
                    for seq in 0..RECORDS {
                        enc.encrypt(
                            Record::new(
                                ContentType::ApplicationData,
                                version(),
                                OutboundPlain::Single(&plaintext),
                            ),
                            seq,
                            &mut out,
                        )
                        .unwrap();
                        out.clear();
                    }
                },
                BatchSize::PerIteration,
            );
        });

        // Seal a batch of records up front; each iteration replays it.
        let mut enc = pair(suite).0;
        let mut sealed = Vec::with_capacity(RECORDS as usize);
        for seq in 0..RECORDS {
            let mut wire = Vec::new();
            enc.encrypt(
                Record::new(
                    ContentType::ApplicationData,
                    version(),
                    OutboundPlain::Single(&plaintext),
                ),
                seq,
                &mut wire,
            )
            .unwrap();
            wire.drain(..5);
            sealed.push(wire);
        }

        group.bench_function(format!("{name}/open"), |b| {
            b.iter_batched(
                || (pair(suite).1, sealed.clone()),
                |(mut dec, records)| {
                    for (seq, mut body) in records.into_iter().enumerate() {
                        let record = Record::new(
                            ContentType::ApplicationData,
                            version(),
                            InboundOpaque(&mut body),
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
