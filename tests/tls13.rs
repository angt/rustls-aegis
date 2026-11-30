//! AEAD round-trips and real TLS 1.3 handshakes over every AEGIS suite.
//!
//! The AEAD and static-property tests at the top need no crypto backend.
//! Everything in `with_backend` builds configs or calls `default_provider()`,
//! so it only compiles with the `aws-lc-rs` or `ring` feature.

use rustls_aegis::rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, Iv, MessageDecrypter, MessageEncrypter, OutboundChunks,
    OutboundPlainMessage,
};
use rustls_aegis::rustls::{ContentType, ProtocolVersion};
use rustls_aegis::rustls::{SupportedCipherSuite, Tls13CipherSuite};

const MESSAGE: &[u8] = b"ping through an AEGIS record";

/// The traffic IV must be 16 bytes: rustls 0.23 defaults to 12, and AEGIS's
/// 96-bit nonce assumption would silently change interoperability with the
/// other implementations of the draft.
#[test]
fn iv_is_sixteen_bytes() {
    for &suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let SupportedCipherSuite::Tls13(suite) = suite else {
            panic!("AEGIS suites are TLS 1.3 only");
        };
        assert_eq!(suite.aead_alg.key_len(), 16);
        assert_eq!(suite.aead_alg.iv_len(), 16);
    }
}

fn pair(
    suite: &'static Tls13CipherSuite,
) -> (Box<dyn MessageEncrypter>, Box<dyn MessageDecrypter>) {
    let iv = Iv::new(&[9u8; 16]).unwrap();
    let key = || AeadKey::from([7u8; 32]);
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

fn tls13(suite: SupportedCipherSuite) -> &'static Tls13CipherSuite {
    suite.tls13().expect("AEGIS suites are TLS 1.3 only")
}

#[test]
fn aead_round_trip() {
    for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let (mut enc, mut dec) = pair(tls13(*suite));

        let mut tls = enc.encrypt(plaintext(MESSAGE), 42).unwrap().encode();
        assert_eq!(tls.len(), 5 + MESSAGE.len() + 1 + 16);

        let opened = dec
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut tls[5..],
                ),
                42,
            )
            .unwrap();
        assert_eq!(opened.typ, ContentType::ApplicationData);
        assert_eq!(opened.payload, MESSAGE);
    }
}

#[test]
fn tampered_record_is_rejected() {
    for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let (mut enc, mut dec) = pair(tls13(*suite));

        let mut tls = enc.encrypt(plaintext(MESSAGE), 1).unwrap().encode();
        tls[5] ^= 0xff;
        let record = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut tls[5..],
        );
        assert!(dec.decrypt(record, 1).is_err());
    }
}

/// The 0.23 default IV is still twelve zero bytes, not zero bytes.
///
/// This is the one public API the backport could have broken silently: with
/// `Default` derived from the new `{ buf, used }` fields it would be a
/// zero-length IV, and a provider starting from the public default would seal
/// every record under the same empty nonce. Pinned here too, because the crate
/// is what a downstream provider would copy.
#[test]
fn default_iv_is_twelve_zero_bytes() {
    let iv = Iv::default();
    assert_eq!(iv.len(), 12);
    assert_eq!(iv.as_ref(), &[0u8; 12]);
}

/// A record must never be sealed or opened under a 12-byte IV: this pins that
/// `iv_len()` actually reaches the nonce derivation.
#[test]
fn twelve_byte_iv_is_rejected() {
    for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let suite = tls13(*suite);
        let key = || AeadKey::from([7u8; 32]);
        let short_iv = Iv::new(&[9u8; 12]).unwrap();

        // Sealing must not silently truncate a 128-bit nonce to 96 bits.
        let mut enc = suite.aead_alg.encrypter(key(), short_iv.clone());
        assert!(enc.encrypt(plaintext(MESSAGE), 1).is_err());

        // A record sealed under the real IV must not open under a short one.
        let mut enc = suite
            .aead_alg
            .encrypter(key(), Iv::new(&[9u8; 16]).unwrap());
        let mut body = enc.encrypt(plaintext(MESSAGE), 1).unwrap().encode()[5..].to_vec();
        let mut dec = suite.aead_alg.decrypter(key(), short_iv);
        let record = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut body,
        );
        assert!(dec.decrypt(record, 1).is_err());
    }
}

#[test]
fn confidentiality_limit_matches_draft() {
    for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        assert_eq!(tls13(*suite).common.confidentiality_limit, 1 << 48);
    }
}

#[test]
fn experimental_code_points_match_the_draft() {
    let codes: Vec<u16> = rustls_aegis::ALL_AEGIS_CIPHER_SUITES
        .iter()
        .map(|suite| suite.suite().into())
        .collect();
    // 0x1307 is the registered 128L identifier; the draft reserves 0xff01 and
    // 0xff03 for local testing of 128X2 and 128X4.
    assert_eq!(codes, vec![0x1307, 0xff01, 0xff03]);
}

/// Handshakes and `default_provider()` need one of the backend features.
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
mod with_backend {
    use std::io::{Read, Write};
    use std::sync::Arc;

    use rustls_aegis::rustls::crypto::CryptoProvider;
    use rustls_aegis::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls_aegis::rustls::{
        CipherSuite, ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig,
        ServerConnection, Tls13CipherSuite,
    };

    use super::MESSAGE;

    #[test]
    fn default_provider_offers_128l_only() {
        // `default_provider()` must enable AEGIS itself, and only the registered
        // suite; the test code points stay opt-in.
        let provider = rustls_aegis::default_provider();
        assert_eq!(
            provider.cipher_suites[0].suite(),
            CipherSuite::Unknown(0x1307)
        );
        assert!(
            !provider
                .cipher_suites
                .iter()
                .any(|s| s.suite() == CipherSuite::Unknown(0xff01)
                    || s.suite() == CipherSuite::Unknown(0xff03))
        );
        assert!(provider.cipher_suites.len() > 1);
        assert!(provider.cipher_suites.iter().any(|s| s.tls13().is_none()));

        // The README quick start: a builder straight from the provider.
        let _client = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let _server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth();
    }

    #[test]
    fn provider_is_idempotent() {
        // `default_provider()` is already wrapped, so wrapping it again must not
        // produce a duplicate 0x1307 entry (that breaks provider order assumptions
        // and criterion's unique benchmark IDs).
        let once = rustls_aegis::provider(rustls_aegis::default_provider());
        let twice = rustls_aegis::provider(once.clone());
        assert_eq!(once.cipher_suites.len(), twice.cipher_suites.len());
        assert_eq!(
            twice
                .cipher_suites
                .iter()
                .filter(|s| s.suite() == CipherSuite::Unknown(0x1307))
                .count(),
            1
        );
    }

    /// Every AEGIS suite negotiates when both endpoints offer only that suite,
    /// and a 16 KiB payload survives the round trip in both directions.
    #[test]
    fn handshake_and_data_exchange() {
        let (roots, certs, key) = test_pki();
        // A 16 KiB write does not fit in one record: rustls fragments at
        // 16 KiB including the header and AEAD overhead, so this also covers
        // reassembly of a second record.
        let payload = vec![0x5a; 16 * 1024];

        for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
            let suite = super::tls13(*suite);
            let (client_cfg, server_cfg) =
                configs(suite, roots.clone(), certs.clone(), key.clone_key());
            let mut pair = Pair::new(client_cfg, server_cfg);
            pair.handshake();

            let expected = suite.common.suite;
            assert_eq!(
                pair.client.negotiated_cipher_suite().unwrap().suite(),
                expected
            );
            assert_eq!(
                pair.server.negotiated_cipher_suite().unwrap().suite(),
                expected
            );

            assert_eq!(pair.client_to_server(&payload), payload);
            assert_eq!(pair.server_to_client(&payload), payload);
        }
    }

    /// The AEGIS provider must not break peers that only speak TLS 1.2.
    #[test]
    fn falls_back_to_aes_gcm_with_tls12_only_peer() {
        let (roots, certs, key) = test_pki();

        // Client offers AEGIS, then the backend defaults (including TLS 1.2 suites).
        let client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls_aegis::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();

        // Server has no TLS 1.3 suites at all, so it can only pick a TLS 1.2 suite.
        let mut server_provider = rustls_aegis::default_provider();
        server_provider
            .cipher_suites
            .retain(|s| s.tls13().is_none());
        let server_config = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");

        let mut pair = Pair::new(Arc::new(client_config), Arc::new(server_config));
        pair.handshake();

        assert_eq!(
            pair.client.protocol_version(),
            Some(ProtocolVersion::TLSv1_2)
        );
        let suite = pair.client.negotiated_cipher_suite().unwrap().suite();
        assert_ne!(
            suite,
            CipherSuite::Unknown(0x1307),
            "must not negotiate AEGIS"
        );

        assert_eq!(pair.client_to_server(MESSAGE), MESSAGE);
    }

    /// A client and server wired to each other through in-memory buffers.
    struct Pair {
        client: ClientConnection,
        server: ServerConnection,
        c_out: Vec<u8>,
        s_out: Vec<u8>,
    }

    impl Pair {
        fn new(client_cfg: Arc<ClientConfig>, server_cfg: Arc<ServerConfig>) -> Self {
            let client =
                ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
                    .expect("client conn");

            Self {
                client,
                server: ServerConnection::new(server_cfg).expect("server conn"),
                c_out: Vec::new(),
                s_out: Vec::new(),
            }
        }

        /// Exchange flights until neither endpoint is handshaking any more.
        fn handshake(&mut self) {
            let mut rounds = 0;
            while self.client.is_handshaking() || self.server.is_handshaking() {
                rounds += 1;
                assert!(rounds < 20, "handshake did not converge");
                self.pump();
            }
        }

        /// Flush both writers into the peer's inbound buffer, then drain both.
        fn pump(&mut self) {
            self.client.write_tls(&mut self.c_out).unwrap();
            self.server.write_tls(&mut self.s_out).unwrap();

            feed(&mut self.server, &mut self.c_out);
            feed(&mut self.client, &mut self.s_out);

            self.server.process_new_packets().expect("server read");
            self.client.process_new_packets().expect("client read");
        }

        /// Send `payload` from the client; return the bytes the server read.
        fn client_to_server(&mut self, payload: &[u8]) -> Vec<u8> {
            self.client.writer().write_all(payload).expect("write");
            self.client.write_tls(&mut self.c_out).unwrap();

            feed(&mut self.server, &mut self.c_out);
            self.server.process_new_packets().expect("server read");
            let mut got = vec![0u8; payload.len()];
            self.server.reader().read_exact(&mut got).unwrap();
            got
        }

        /// Send `payload` from the server; return the bytes the client read.
        fn server_to_client(&mut self, payload: &[u8]) -> Vec<u8> {
            self.server.writer().write_all(payload).expect("write");
            self.server.write_tls(&mut self.s_out).unwrap();

            feed(&mut self.client, &mut self.s_out);
            self.client.process_new_packets().expect("client read");
            let mut got = vec![0u8; payload.len()];
            self.client.reader().read_exact(&mut got).unwrap();
            got
        }
    }

    /// Self-signed cert for `localhost` plus a root store trusting it.
    fn test_pki() -> (
        RootCertStore,
        Vec<rustls_aegis::rustls::pki_types::CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate().expect("generate key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        let cert = params.self_signed(&key).expect("self-sign");

        let cert_der = cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add root");

        let key_der: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der()).into();

        (roots, vec![cert_der], key_der)
    }

    fn configs(
        suite: &'static Tls13CipherSuite,
        roots: RootCertStore,
        certs: Vec<rustls_aegis::rustls::pki_types::CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        // Offer only the suite under test so negotiation is deterministic.
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![rustls_aegis::rustls::SupportedCipherSuite::Tls13(suite)],
            ..rustls_aegis::default_provider()
        });

        let client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");

        (Arc::new(client), Arc::new(server))
    }

    /// 0.23 has no common trait for the two connection types.
    trait Inbound {
        fn read_inbound(&mut self, rd: &mut dyn Read) -> std::io::Result<usize>;
    }

    impl Inbound for ClientConnection {
        fn read_inbound(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
            self.read_tls(rd)
        }
    }

    impl Inbound for ServerConnection {
        fn read_inbound(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
            self.read_tls(rd)
        }
    }

    /// Hand every queued wire byte to `conn` as inbound TLS.
    ///
    /// `read_tls` may take only part of a large flight, so loop until the
    /// buffer is drained: dropping the rest would silently lose records.
    fn feed(conn: &mut impl Inbound, wire: &mut Vec<u8>) {
        let mut src = wire.as_slice();
        while !src.is_empty() {
            let taken = conn.read_inbound(&mut src).expect("read_tls");
            assert!(taken > 0, "read_tls stopped consuming bytes");
        }
        wire.clear();
    }
}
