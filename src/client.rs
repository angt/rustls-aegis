#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
compile_error!(
    "the demo client calls `default_provider()`; enable the `aws-lc-rs` or `ring` feature"
);

// `default_provider()` returns `aws-lc-rs` when both backends are on, so the
// demo would silently ignore `ring`.
#[cfg(all(feature = "aws-lc-rs", feature = "ring"))]
compile_error!(
    "the demo client calls `default_provider()`, which cannot serve two backends; \
     enable only one of `aws-lc-rs` or `ring`"
);

use clap::Parser;
use std::borrow::Cow;
use std::io::Write;
use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::Arc;
use url::Url;

use rustls::crypto::CipherSuite;
use rustls::{ClientConfig, RootCertStore, Tls13CipherSuite, VecInput};

#[derive(Parser, Debug)]
#[command(name = "client")]
#[command(about = "TLS 1.3 client with AEGIS cipher suite support", long_about = None)]
struct Args {
    #[arg(default_value = "https://aegis.libsodium.org")]
    url: String,

    /// Cipher suite index, or a name such as `AEGIS`, `128L` or `AES128`.
    #[arg(short, long)]
    cipher_suite: Option<String>,
}

/// The draft's registered and local-testing identifiers, which rustls prints as
/// bare hex because it does not know them.
fn aegis_suites() -> Vec<(&'static Tls13CipherSuite, &'static str)> {
    vec![
        (rustls_aegis::TLS_AEGIS_128L_SHA256, "TLS_AEGIS_128L_SHA256"),
        (
            rustls_aegis::TLS_AEGIS_128X2_SHA256,
            "TLS_AEGIS_128X2_SHA256",
        ),
        (
            rustls_aegis::TLS_AEGIS_128X4_SHA256,
            "TLS_AEGIS_128X4_SHA256",
        ),
    ]
}

fn suite_name(suite: CipherSuite) -> String {
    match aegis_suites().iter().find(|(s, _)| s.common.suite == suite) {
        Some((_, name)) => (*name).to_owned(),
        None => format!("{suite:?}"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    let url = Url::parse(&args.url)?;
    if url.scheme() != "https" {
        return Err("only HTTPS URLs are supported".into());
    }
    let hostname = url
        .host_str()
        .ok_or("invalid URL: missing hostname")?
        .to_owned();
    let port = url.port().unwrap_or(443);

    let mut provider = rustls_aegis::default_provider();

    // The provider offers 128L by default; list the 128X2/128X4 test suites too
    // so they can be selected explicitly.
    let mut candidates: Vec<&'static Tls13CipherSuite> =
        rustls_aegis::ALL_AEGIS_CIPHER_SUITES.to_vec();
    for suite in provider.tls13_cipher_suites.iter() {
        if !candidates
            .iter()
            .any(|c| c.common.suite == suite.common.suite)
        {
            candidates.push(suite);
        }
    }

    println!("Available TLS 1.3 cipher suites:");
    for (i, suite) in candidates.iter().enumerate() {
        println!("  {i}: {}", suite_name(suite.common.suite));
    }

    if let Some(selection) = &args.cipher_suite {
        let selected = select(&candidates, selection)?;
        println!("\nUsing {} cipher suite(s)", selected.len());
        provider.tls13_cipher_suites = Cow::Owned(selected);
        // AEGIS is TLS 1.3 only; dropping the TLS 1.2 suites stops a peer that
        // speaks only TLS 1.2 from negotiating AES-GCM instead.
        provider.tls12_cipher_suites = Cow::Owned(Vec::new());
    }

    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    };

    let config = Arc::new(
        ClientConfig::builder(Arc::new(provider))
            .with_root_certificates(root_store)
            .with_no_client_auth()?,
    );

    let server_name = rustls::pki_types::ServerName::try_from(hostname.clone())?;
    let mut sock = TcpStream::connect((hostname.as_str(), port))?;
    println!("Connected to {hostname}:{port}");

    let mut tls_out = Vec::new();
    let mut conn = config.connect(server_name).build(&mut tls_out)?;
    let mut tls_in = VecInput::default();
    let mut plaintext = Vec::new();

    // The client speaks first; keep exchanging flights until the handshake ends.
    while conn.is_handshaking() {
        sock.write_all(&tls_out)?;
        tls_out.clear();

        if tls_in.read(&mut sock)? == 0 {
            return Err("server closed the connection during the handshake".into());
        }
        conn.read_tls(&mut tls_in, &mut tls_out)
            .handle_all(&mut plaintext)?;
    }

    println!(
        "Handshake completed: {:?} over {:?}",
        conn.negotiated_cipher_suite()
            .map(|s| suite_name(s.suite())),
        conn.protocol_version()
    );

    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let request = format!("GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    conn.write(request.as_bytes().into(), &mut tls_out)?;
    sock.write_all(&tls_out)?;
    tls_out.clear();

    while tls_in.read(&mut sock)? > 0 {
        let state = conn
            .read_tls(&mut tls_in, &mut tls_out)
            .handle_all(&mut plaintext)?;
        if !tls_out.is_empty() {
            sock.write_all(&tls_out)?;
            tls_out.clear();
        }
        if state.peer_has_closed() {
            break;
        }
    }

    // Be polite: tell the peer we are done, even if it already closed.
    if conn.send_close_notify(&mut tls_out).is_ok() && !tls_out.is_empty() {
        let _ = sock.write_all(&tls_out);
    }

    println!("\nResponse:\n{}", String::from_utf8_lossy(&plaintext));

    Ok(())
}

/// Resolves an index or a name (`AEGIS`, `128L`, `AES128`, ...) to suites.
fn select(
    candidates: &[&'static Tls13CipherSuite],
    selection: &str,
) -> Result<Vec<&'static Tls13CipherSuite>, String> {
    if let Ok(index) = selection.parse::<usize>() {
        return match candidates.get(index) {
            Some(suite) => Ok(vec![*suite]),
            None => Err(format!(
                "invalid cipher suite index {index}: must be 0-{}",
                candidates.len() - 1
            )),
        };
    }

    // Comparing without underscores lets `AES128` match `TLS13_AES_128_GCM_SHA256`.
    let normalise = |s: &str| s.to_uppercase().replace('_', "");
    let needle = normalise(selection);
    let matches: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|s| normalise(&suite_name(s.common.suite)).contains(&needle))
        .collect();

    if matches.is_empty() {
        return Err(format!("no cipher suite matching '{selection}'"));
    }
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::{aegis_suites, select};

    fn selected(selection: &str) -> Vec<u16> {
        let candidates: Vec<_> = aegis_suites().iter().map(|(suite, _)| *suite).collect();
        select(&candidates, selection)
            .expect("selection")
            .iter()
            .map(|suite| suite.common.suite.0)
            .collect()
    }

    #[test]
    fn select_whole_family_or_one_suite() {
        // `AEGIS` matches the family; `128L` only the registered suite.
        assert_eq!(selected("AEGIS"), vec![0x1307, 0xff01, 0xff03]);
        assert_eq!(selected("128L"), vec![0x1307]);
    }
}
