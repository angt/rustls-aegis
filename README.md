# rustls-aegis

AEGIS cipher suites for [rustls], following [draft-denis-tls-aegis].

## Usage

`default_provider()` returns the backend provider with `TLS_AEGIS_128L_SHA256`
prepended, so AEGIS is offered without further setup:

```rust
let config = rustls::ClientConfig::builder_with_provider(rustls_aegis::default_provider().into())
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
```

The same call works with `ServerConfig`. `default_provider()` needs one of the
backend features (`aws-lc-rs`, on by default, or `ring`). If you already assemble
your own provider, wrap it with `rustls_aegis::provider(base)` instead; that needs
no backend feature.

### Why this branch needs patched rustls

This branch targets **rustls 0.23**, because downstream `reqwest`-based clients
are stuck on it. Upstream 0.23 fixes the TLS 1.3 traffic IV at 12 bytes; AEGIS
needs 16. The `iv_len()` hook that makes the IV length a property of the AEAD is
a 0.24 API, so this branch depends on a backport of it:

```toml
rustls = { git = "https://github.com/angt/rustls", tag = "aegis-0.23.46-2" }
```

The backport keeps the 12-byte default, so every built-in suite behaves exactly
as in upstream 0.23.46; only an AEAD that overrides `iv_len()` sees a wider IV.
`0.23` has no way to add a cipher suite without that hook, so there is no
upstream-only configuration that works.

The `master` branch targets rustls 0.24, where this is not needed.

### What a third-party provider has to change

rustls' own suites are untouched, but three public items do change, so a provider
that uses them needs source changes:

| rustls 0.23.46 | this fork | note |
| --- | --- | --- |
| `Iv::new([u8; 12])` | `Iv::new(&[u8]) -> Result<Iv, Error>` | takes any length up to 16; call sites gain a `?` |
| `Nonce(pub [u8; 12])`, `nonce.0` | private fields; `nonce.as_bytes()`, `nonce.len()`, `nonce.to_array::<N>()?` | field access becomes a method call |
| `Iv::default()` | unchanged: 12 zero bytes | deliberately written out, not derived — deriving it from the new fields would give an *empty* IV and repeat one nonce forever |

The last one is the only place the backport could have been silently wrong rather
than merely source-breaking, so both this crate and the fork pin it with a test.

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
to agree on them, so add the constants to the provider's `cipher_suites` by hand
when you control the whole setup.

`0xff01` and `0xff03` are the values the draft assigns to the 128-bit variants.
The pinned OpenSSL fork uses the same numbers; `0xff02` and `0xff04` there are
the 256-bit suites, not these.

## Demo

The demo binary is behind the `demo` feature, so a plain dependency does not
pull in `clap`, `url` or `webpki-roots`:

```sh
cargo run --features demo --bin client -- https://aegis.libsodium.org
cargo run --features demo --bin client -- --cipher-suite 128L https://example.com
cargo run --features demo --bin client -- --cipher-suite AEGIS https://example.com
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
