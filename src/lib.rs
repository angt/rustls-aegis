//! AEGIS cipher suites for [rustls], as proposed in
//! [draft-denis-tls-aegis].
//!
//! [rustls]: https://github.com/rustls/rustls
//! [draft-denis-tls-aegis]: https://datatracker.ietf.org/doc/draft-denis-tls-aegis/

pub use rustls;

use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{CipherSuite, CipherSuiteCommon, SupportedCipherSuite, Tls13CipherSuite};

mod aead;
mod hash;
mod hmac;

/// The draft requires a key update before 2^48 records under one key.
const CONFIDENTIALITY_LIMIT: u64 = 1 << 48;

macro_rules! aegis_suite {
    ($name:ident, $code:expr, $aead:path, $doc:literal) => {
        #[doc = $doc]
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls13(&Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::Unknown($code),
                hash_provider: &hash::Sha256,
                confidentiality_limit: CONFIDENTIALITY_LIMIT,
            },
            hkdf_provider: &HkdfUsingHmac(&hmac::Sha256Hmac),
            aead_alg: &$aead,
            quic: None,
        });
    };
}

// The draft's registered identifier for AEGIS-128L; the experimental suites
// reuse the values the draft reserves for local testing.
aegis_suite!(
    TLS_AEGIS_128L_SHA256,
    0x1307,
    aead::Aegis128L,
    "`TLS_AEGIS_128L_SHA256`, the registered identifier."
);
aegis_suite!(
    TLS_AEGIS_128X2_SHA256,
    0xff01,
    aead::Aegis128X2,
    "`TLS_AEGIS_128X2_SHA256`, a local-testing identifier; not offered by \
     [`provider`], add it to the provider's cipher suites yourself."
);
aegis_suite!(
    TLS_AEGIS_128X4_SHA256,
    0xff03,
    aead::Aegis128X4,
    "`TLS_AEGIS_128X4_SHA256`, a local-testing identifier; not offered by \
     [`provider`], add it to the provider's cipher suites yourself."
);

/// Every implemented suite, including the local-testing 128X2/128X4 code points.
pub static ALL_AEGIS_CIPHER_SUITES: &[SupportedCipherSuite] = &[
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
        .cipher_suites
        .iter()
        .any(|s| s.suite() == TLS_AEGIS_128L_SHA256.suite())
    {
        return default;
    }

    let mut cipher_suites = vec![TLS_AEGIS_128L_SHA256];
    cipher_suites.extend(default.cipher_suites.iter().copied());

    rustls::crypto::CryptoProvider {
        cipher_suites,
        ..default
    }
}

/// [`provider`] applied to the aws-lc-rs default.
///
/// Only available with the `aws-lc-rs` feature (on by default). When `ring` is
/// also enabled this is the provider you get, and the ring variant below is
/// compiled out; use [`provider`] with `rustls::crypto::ring::default_provider()`
/// yourself if you want both in one process.
#[cfg(feature = "aws-lc-rs")]
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    provider(rustls::crypto::aws_lc_rs::default_provider())
}

/// [`provider`] applied to the ring default.
///
/// Only available with the `ring` feature and without `aws-lc-rs`.
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    provider(rustls::crypto::ring::default_provider())
}
