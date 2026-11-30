//! AEAD round-trips and real TLS 1.3 handshakes over every AEGIS suite.
//!
//! The AEAD and static-property tests at the top need no crypto backend.
//! Everything in `with_backend` builds configs or calls `default_provider()`,
//! so it only compiles with the `aws-lc-rs` or `ring` feature.

use rustls_aegis::rustls::Tls13CipherSuite;
use rustls_aegis::rustls::crypto::cipher::{
    AeadKey, EncodableVersion, InboundOpaque, Iv, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter,
};
use rustls_aegis::rustls::enums::{ContentType, ProtocolVersion};

const MESSAGE: &[u8] = b"ping through an AEGIS record";

fn version() -> EncodableVersion {
    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2)
}

fn pair(suite: &'static Tls13CipherSuite) -> (Box<dyn RecordEncrypter>, Box<dyn RecordDecrypter>) {
    let iv = Iv::new(&[9u8; 16]).unwrap();
    let key = || AeadKey::from([7u8; 16]);
    (
        suite.aead_alg.encrypter(key(), iv.clone()),
        suite.aead_alg.decrypter(key(), iv),
    )
}

#[test]
fn aead_round_trip() {
    for &suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let (mut enc, mut dec) = pair(suite);

        let mut tls = Vec::new();
        enc.encrypt(
            Record::new(
                ContentType::ApplicationData,
                version(),
                OutboundPlain::Single(MESSAGE),
            ),
            42,
            &mut tls,
        )
        .unwrap();

        let mut body = tls[5..].to_vec();
        let opened = dec
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    version(),
                    InboundOpaque(&mut body),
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
    for &suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        let (mut enc, mut dec) = pair(suite);

        let mut tls = Vec::new();
        enc.encrypt(
            Record::new(
                ContentType::ApplicationData,
                version(),
                OutboundPlain::Single(MESSAGE),
            ),
            1,
            &mut tls,
        )
        .unwrap();

        let mut body = tls[5..].to_vec();
        body[0] ^= 0xff;
        let record = Record::new(
            ContentType::ApplicationData,
            version(),
            InboundOpaque(&mut body),
        );
        assert!(dec.decrypt(record, 1).is_err());
    }
}

#[test]
fn confidentiality_limit_matches_draft() {
    for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
        assert_eq!(suite.common.confidentiality_limit, 1 << 48);
    }
}

/// Handshakes and `default_provider()` need one of the backend features.
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
mod with_backend {
    use std::sync::Arc;

    use rustls_aegis::rustls::crypto::CipherSuite;
    use rustls_aegis::rustls::crypto::{CryptoProvider, Identity};
    use rustls_aegis::rustls::enums::ProtocolVersion;
    use rustls_aegis::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls_aegis::rustls::server::ServerSide;
    use rustls_aegis::rustls::{
        ClientConfig, ClientSide, Connection, RootCertStore, ServerConfig, Tcp, VecInput,
    };

    use super::{MESSAGE, Tls13CipherSuite};

    #[test]
    fn default_provider_offers_128l_only() {
        // `default_provider()` must enable AEGIS itself, and only the registered
        // suite; the test code points stay opt-in.
        let provider = rustls_aegis::default_provider();
        let suites = &provider.tls13_cipher_suites;
        assert_eq!(suites[0].common.suite, CipherSuite(0x1307));
        assert!(!suites.iter().any(
            |s| s.common.suite == CipherSuite(0xff01) || s.common.suite == CipherSuite(0xff03)
        ));
        assert!(suites.len() > 1);
        assert!(!provider.tls12_cipher_suites.is_empty());

        // The README quick start: a builder straight from the provider.
        let _client = ClientConfig::builder(provider.clone().into());
        let _server = ServerConfig::builder(provider.into());
    }

    #[test]
    fn provider_is_idempotent() {
        // `default_provider()` is already wrapped, so wrapping it again must not
        // produce a duplicate 0x1307 entry (that breaks provider order assumptions
        // and criterion's unique benchmark IDs).
        let once = rustls_aegis::provider(rustls_aegis::default_provider());
        let twice = rustls_aegis::provider(once.clone());
        assert_eq!(
            once.tls13_cipher_suites.len(),
            twice.tls13_cipher_suites.len()
        );
        assert_eq!(
            twice
                .tls13_cipher_suites
                .iter()
                .filter(|s| s.common.suite == CipherSuite(0x1307))
                .count(),
            1
        );
    }

    /// Every AEGIS suite negotiates when both endpoints offer only that suite,
    /// and a 16 KiB payload survives the round trip in both directions.
    #[test]
    fn handshake_and_data_exchange() {
        let (roots, identity, key) = test_pki();
        // A 16 KiB write does not fit in one record: rustls fragments at
        // 16 KiB including the header and AEAD overhead, so this also covers
        // reassembly of a second record.
        let payload = vec![0x5a; 16 * 1024];

        for suite in rustls_aegis::ALL_AEGIS_CIPHER_SUITES {
            let (client_cfg, server_cfg) =
                configs(suite, roots.clone(), identity.clone(), key.clone_key());
            let mut pair = Pair::new(client_cfg, server_cfg);
            pair.handshake();

            let expected = CipherSuite(suite.common.suite.0);
            assert_eq!(
                pair.client
                    .negotiated_cipher_suite()
                    .expect("suite")
                    .suite(),
                expected
            );
            assert_eq!(
                pair.server
                    .negotiated_cipher_suite()
                    .expect("suite")
                    .suite(),
                expected
            );

            assert_eq!(pair.client_to_server(&payload), payload);
            assert_eq!(pair.server_to_client(&payload), payload);
        }
    }

    /// The AEGIS provider must not break peers that only speak TLS 1.2.
    #[test]
    fn falls_back_to_aes_gcm_with_tls12_only_peer() {
        let (roots, identity, key) = test_pki();

        // Client offers AEGIS, then the backend defaults (including TLS 1.2 suites).
        let client_provider = Arc::new(rustls_aegis::default_provider());
        // Server has no TLS 1.3 suites at all, so it can only pick a TLS 1.2 suite.
        let server_provider = Arc::new(CryptoProvider {
            tls13_cipher_suites: Vec::new().into(),
            ..rustls_aegis::default_provider()
        });

        let client_cfg = Arc::new(
            ClientConfig::builder(client_provider)
                .with_root_certificates(roots)
                .with_no_client_auth()
                .expect("client config"),
        );
        let server_cfg = Arc::new(
            ServerConfig::builder(server_provider)
                .with_no_client_auth()
                .with_single_cert(identity, key)
                .expect("server config"),
        );

        let mut pair = Pair::new(client_cfg, server_cfg);
        pair.handshake();

        assert_eq!(
            pair.client.protocol_version(),
            Some(ProtocolVersion::TLSv1_2)
        );
        let suite = pair
            .client
            .negotiated_cipher_suite()
            .expect("suite")
            .suite();
        assert_ne!(suite, CipherSuite(0x1307), "must not negotiate AEGIS");

        assert_eq!(pair.client_to_server(MESSAGE), MESSAGE);
    }

    /// A client and server wired to each other through in-memory buffers.
    struct Pair {
        client: Connection<ClientSide, Tcp>,
        server: Connection<ServerSide, Tcp>,
        c_out: Vec<u8>,
        s_out: Vec<u8>,
        c_in: VecInput,
        s_in: VecInput,
        c_plain: Vec<u8>,
        s_plain: Vec<u8>,
    }

    impl Pair {
        fn new(client_cfg: Arc<ClientConfig>, server_cfg: Arc<ServerConfig>) -> Self {
            let mut c_out = Vec::new();
            let client = client_cfg
                .connect(ServerName::try_from("localhost").unwrap())
                .build(&mut c_out)
                .expect("build client");

            Self {
                client,
                server: Connection::<ServerSide, _>::new(server_cfg).expect("server conn"),
                c_out,
                s_out: Vec::new(),
                c_in: VecInput::default(),
                s_in: VecInput::default(),
                c_plain: Vec::new(),
                s_plain: Vec::new(),
            }
        }

        /// Exchange flights until neither endpoint is handshaking any more.
        fn handshake(&mut self) {
            let mut rounds = 0;
            while self.client.is_handshaking() || self.server.is_handshaking() {
                rounds += 1;
                assert!(rounds < 20, "handshake did not converge");

                deliver(&mut self.c_out, &mut self.s_in);
                deliver(&mut self.s_out, &mut self.c_in);

                self.server
                    .read_tls(&mut self.s_in, &mut self.s_out)
                    .handle_all(&mut self.s_plain)
                    .expect("server read");
                self.client
                    .read_tls(&mut self.c_in, &mut self.c_out)
                    .handle_all(&mut self.c_plain)
                    .expect("client read");
            }
        }

        /// Send `payload` from the client; return the bytes the server read.
        fn client_to_server(&mut self, payload: &[u8]) -> &[u8] {
            self.s_plain.clear();
            self.client
                .write(payload.into(), &mut self.c_out)
                .expect("write");
            deliver(&mut self.c_out, &mut self.s_in);
            self.server
                .read_tls(&mut self.s_in, &mut self.s_out)
                .handle_all(&mut self.s_plain)
                .expect("server read");
            &self.s_plain
        }

        /// Send `payload` from the server; return the bytes the client read.
        fn server_to_client(&mut self, payload: &[u8]) -> &[u8] {
            self.c_plain.clear();
            self.server
                .write(payload.into(), &mut self.s_out)
                .expect("write");
            deliver(&mut self.s_out, &mut self.c_in);
            self.client
                .read_tls(&mut self.c_in, &mut self.c_out)
                .handle_all(&mut self.c_plain)
                .expect("client read");
            &self.c_plain
        }
    }

    /// Self-signed cert for `localhost` plus a root store trusting it.
    fn test_pki() -> (
        RootCertStore,
        Arc<Identity<'static>>,
        PrivateKeyDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate().expect("generate key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        let cert = params.self_signed(&key).expect("self-sign");

        let cert_der = cert.der().clone();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add root");

        let identity = Arc::new(Identity::from_cert_chain(vec![cert_der]).expect("identity"));
        let key_der: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key.serialize_der()).into();

        (roots, identity, key_der)
    }

    fn configs(
        suite: &'static Tls13CipherSuite,
        roots: RootCertStore,
        identity: Arc<Identity<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        // Offer only the suite under test so negotiation is deterministic.
        let provider = Arc::new(CryptoProvider {
            tls13_cipher_suites: vec![suite].into(),
            ..rustls_aegis::default_provider()
        });

        let client = ClientConfig::builder(provider.clone())
            .with_root_certificates(roots)
            .with_no_client_auth()
            .expect("client config");

        let server = ServerConfig::builder(provider)
            .with_no_client_auth()
            .with_single_cert(identity, key)
            .expect("server config");

        (Arc::new(client), Arc::new(server))
    }

    /// Move all pending TLS bytes from `wire` into `input`.
    ///
    /// `VecInput` grows its buffer in 4 KiB steps, so one `read` only takes part
    /// of a larger flight; dropping the rest would silently lose records. `Read`
    /// for `&[u8]` consumes what it copied, so loop until the slice is empty.
    fn deliver(wire: &mut Vec<u8>, input: &mut VecInput) {
        let mut src = wire.as_slice();
        while !src.is_empty() {
            let taken = input.read(&mut src).expect("buffer write");
            assert!(taken > 0, "VecInput accepted no more bytes");
        }
        wire.clear();
    }
}
