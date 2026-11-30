# rustls-aegis

AEGIS cipher suites for [rustls], following [draft-denis-tls-aegis].

PoC: Do not use it.

## Usage

`default_provider()` returns the backend provider with `TLS_AEGIS_128L_SHA256`
prepended, so AEGIS is offered without further setup:

```rust
let config = rustls::ClientConfig::builder(rustls_aegis::default_provider().into());
```

The same call works with `ServerConfig::builder`. `default_provider()` needs one
of the backend features (`aws-lc-rs`, on by default, or `ring`). If you already
assemble your own provider, wrap it with `rustls_aegis::provider(base)` instead;
that needs no backend feature.

Requires rustls 0.24: stable 0.23 fixes the TLS 1.3 IV at 12 bytes, while AEGIS
needs 16.

`rust-version` is 1.88. The library itself needs only 1.87; the higher floor is
the patched `time` (0.3.47+) that the test tooling depends on, all of whose
releases require 1.88.

## Cipher suites

| Constant | Code point | Offered by default |
| --- | --- | --- |
| `TLS_AEGIS_128L_SHA256` | `0x1307` (registered) | yes |
| `TLS_AEGIS_128X2_SHA256` | `0xff01` (local testing) | no |
| `TLS_AEGIS_128X4_SHA256` | `0xff03` (local testing) | no |

The 128X2/128X4 identifiers are reserved for local testing. Both endpoints have
to agree on them, so add the constants to the provider's `tls13_cipher_suites`
by hand when you control the whole setup.

## Demo

The demo binary is behind the `demo` feature, so a plain dependency does not
pull in `clap`, `url` or `webpki-roots`:

```sh
cargo run --features demo --bin client -- https://aegis.libsodium.org
cargo run --features demo --bin client -- --cipher-suite 128L https://example.com
```

`--cipher-suite` accepts an index from the printed list, or a name such as
`AEGIS`, `128L` or `AES128`. Use `--cipher-suite AEGIS` to offer all implemented
AEGIS variants, or `--cipher-suite 128L` to require the registered 128L suite.
Any selection clears the TLS 1.2 suites, so a TLS-1.2-only peer fails instead of
silently negotiating AES-GCM.

## Tests

The AEAD tests need no crypto backend:

```sh
cargo test --no-default-features
```

`aegis` compiles bundled C, so every build needs a C compiler, including this
one. Handshake tests call `default_provider()`, so they also need one of the
backend features: `cargo test --no-default-features --features ring`.

Enabling both `aws-lc-rs` and `ring` is allowed for the library, so
`--all-features` builds still work, but `default_provider()` then returns the
aws-lc-rs one and the demo binary refuses to build rather than silently ignore
`ring`. Build the demo with exactly one backend.

[rustls]: https://github.com/rustls/rustls
[draft-denis-tls-aegis]: https://datatracker.ietf.org/doc/draft-denis-tls-aegis/
