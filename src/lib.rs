//! AEGIS cipher suites for [rustls], as proposed in
//! [draft-denis-tls-aegis].
//!
//! [draft-denis-tls-aegis]: https://datatracker.ietf.org/doc/draft-denis-tls-aegis/

pub use rustls;

use rustls::crypto::CipherSuite;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::version::TLS13_VERSION;
use rustls::{CipherSuiteCommon, Tls13CipherSuite};

mod aead;
mod hash;
mod hmac;

/// `TLS_AEGIS_128L_SHA256`, the registered identifier.
pub static TLS_AEGIS_128L_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite(0x1307),
        hash_provider: &hash::Sha256,
        // The draft requires a key update before 2^48 records under one key.
        confidentiality_limit: 1 << 48,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &HkdfUsingHmac(&hmac::Sha256Hmac),
    aead_alg: &aead::Aegis128L,
    quic: None,
};

/// `TLS_AEGIS_128X2_SHA256`, a local-testing identifier; not offered by
/// [`provider`], add it to the provider's `tls13_cipher_suites` yourself.
pub static TLS_AEGIS_128X2_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite(0xff01),
        hash_provider: &hash::Sha256,
        confidentiality_limit: 1 << 48,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &HkdfUsingHmac(&hmac::Sha256Hmac),
    aead_alg: &aead::Aegis128X2,
    quic: None,
};

/// `TLS_AEGIS_128X4_SHA256`, a local-testing identifier; not offered by
/// [`provider`], add it to the provider's `tls13_cipher_suites` yourself.
pub static TLS_AEGIS_128X4_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite(0xff03),
        hash_provider: &hash::Sha256,
        confidentiality_limit: 1 << 48,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &HkdfUsingHmac(&hmac::Sha256Hmac),
    aead_alg: &aead::Aegis128X4,
    quic: None,
};

/// Every implemented suite, including the local-testing 128X2/128X4 code points.
pub static ALL_AEGIS_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    TLS_AEGIS_128L_SHA256,
    TLS_AEGIS_128X2_SHA256,
    TLS_AEGIS_128X4_SHA256,
];

/// Prepends [`TLS_AEGIS_128L_SHA256`] to `default`.
///
/// Idempotent: if `default` already offers `0x1307` (for example because it came
/// from [`default_provider`]), it is not added a second time.
pub fn provider(default: rustls::crypto::CryptoProvider) -> rustls::crypto::CryptoProvider {
    if default
        .tls13_cipher_suites
        .iter()
        .any(|s| s.common.suite == TLS_AEGIS_128L_SHA256.common.suite)
    {
        return default;
    }

    let mut tls13_cipher_suites = vec![TLS_AEGIS_128L_SHA256];
    tls13_cipher_suites.extend(default.tls13_cipher_suites.iter().copied());

    rustls::crypto::CryptoProvider {
        tls13_cipher_suites: tls13_cipher_suites.into(),
        ..default
    }
}

/// [`provider`] applied to the aws-lc-rs default.
///
/// Only available with the `aws-lc-rs` feature (on by default). When `ring` is
/// also enabled this is the provider you get, and the ring variant below is
/// compiled out; use [`provider`] with `rustls_ring::DEFAULT_PROVIDER` yourself
/// if you want both in one process.
#[cfg(feature = "aws-lc-rs")]
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    provider(rustls_aws_lc_rs::DEFAULT_PROVIDER.clone())
}

/// [`provider`] applied to the ring default.
///
/// Only available with the `ring` feature and without `aws-lc-rs`.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    provider(rustls_ring::DEFAULT_PROVIDER.clone())
}
