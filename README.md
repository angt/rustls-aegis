# rustls-aegis

AEGIS cipher suites support for `rustls`, implementing [draft-denis-tls-aegis](https://datatracker.ietf.org/doc/draft-denis-tls-aegis/).

## Status

Experimental. Fully interoperates with other TLS 1.3 implementations supporting AEGIS cipher suites.

## Supported cipher suites

- `TLS_AEGIS_128L_SHA256` (0x1306)
- `TLS_AEGIS_128X2_SHA256` (0xff01, experimental)
- `TLS_AEGIS_128X4_SHA256` (0xff03, experimental)

## Usage

```rust
use rustls::crypto::aws_lc_rs;

let provider = rustls_aegis::provider(aws_lc_rs::DEFAULT_PROVIDER.clone());
```

This returns a `CryptoProvider` with AEGIS cipher suites prepended to the default ones.

## Cargo Features

- `aws-lc-rs` (default) - Use aws-lc-rs as the crypto backend
- `ring` - Use ring as the crypto backend

## Test server

```sh
cargo run --bin client -- https://aegis.libsodium.org
```
