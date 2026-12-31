//! Interfaces §§4.3, 5: the real TLS 1.3 connection reports the actual leaf key, keeps every
//! exchange on the one connection and never follows a redirect.

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair};
use sandbox_client::connection::{call, Tls};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::sha256;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// A client's key, for which these servers do not ask.
fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

struct Pki {
    leaf: Vec<u8>,
    key: Vec<u8>,
    spki: Vec<u8>,
}

fn pki() -> Pki {
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Pki {
        leaf: leaf.der().to_vec(),
        key: key.serialize_der(),
        spki: key.public_key_der(),
    }
}

/// Serves one TLS 1.3 listener; counts accepted connections.
async fn serve(pki: &Pki) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    serve_versions(pki, &[&rustls::version::TLS13]).await
}

async fn serve_versions(
    pki: &Pki,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.leaf.clone().into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(pki.key.clone().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service =
                    service_fn(|request: http::Request<hyper::body::Incoming>| async move {
                        let response = if request.uri().path() == "/redirect" {
                            http::Response::builder()
                                .status(302)
                                .header("location", "https://198.51.100.1:8700/")
                                .body(Full::new(Bytes::from_static(b"moved")))
                        } else if request.uri().query() == Some("chunked") {
                            http::Response::builder()
                                .header("transfer-encoding", "chunked")
                                .body(Full::new(Bytes::from_static(b"ok")))
                        } else if let Some(length) = request.uri().query() {
                            let body = vec![0; length.parse().unwrap()];
                            http::Response::builder().body(Full::new(body.into()))
                        } else {
                            http::Response::builder().body(Full::new(Bytes::from_static(b"ok")))
                        };
                        Ok::<_, http::Error>(response.unwrap())
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (address, accepted)
}

#[tokio::test]
async fn one_connection_with_its_actual_key_and_no_redirects() {
    let pki = pki();
    let (address, accepted) = serve(&pki).await;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut exchange = Tls::new()
        .unwrap()
        .open_at(address, ip, &key())
        .await
        .unwrap();
    assert_eq!(exchange.spki_sha256(), sha256(&pki.spki));
    let (status, body) = call(
        &mut exchange,
        http::Method::GET,
        "/redirect",
        &[],
        Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!((status, body.as_slice()), (302, &b"moved"[..]));
    let (status, body) = call(&mut exchange, http::Method::POST, "/x", &[], b"{}".to_vec())
        .await
        .unwrap();
    assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Security Protocol S4, Extensions X12.1: an evidence answer has a known length of at most 2 MiB.
/// A longer one, or one whose length is not known before its end, is refused before any of it is
/// kept. Other answers have no such bound.
#[tokio::test]
async fn an_evidence_answer_is_bounded_by_its_known_length() {
    let pki = pki();
    let (address, _) = serve(&pki).await;
    let tls = Tls::new().unwrap();
    for (path, taken) in [
        ("/v1/sandbox/session?2097152", 2_097_152),
        ("/v1/sandbox/session?2097153", 0),
        ("/v1/sandbox/session?chunked", 0),
        ("/files?2097153", 2_097_153),
        ("/files?chunked", 2),
    ] {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut exchange = tls.open_at(address, ip, &key()).await.unwrap();
        let mut seen = 0;
        let mut sink = |part: &[u8]| seen += part.len();
        let status = exchange.request(http::Method::POST, path, &[], Vec::new(), &mut sink);
        let status = status.await.ok();
        assert_eq!(
            (status, seen),
            ((taken > 0).then_some(200), taken),
            "{path}"
        );
    }
}

/// Interfaces §4.3 and T §8.1: TLS 1.3 only; a server without it is refused.
#[tokio::test]
async fn a_server_without_tls13_is_refused() {
    let pki = pki();
    let (address, accepted) = serve_versions(&pki, &[&rustls::version::TLS12]).await;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(Tls::new()
        .unwrap()
        .open_at(address, ip, &key())
        .await
        .is_err());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Interfaces §2 and T §8.1: the Origin path dials only an eligible public address; a private,
/// loopback, link-local or documentation address is refused before any connection.
#[tokio::test]
async fn an_origin_without_an_eligible_public_address_is_refused() {
    let tls = Tls::new().unwrap();
    for ip in [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.7",
        "::1",
        "fe80::1",
    ] {
        let origin = Origin(ip.parse().unwrap(), 23456);
        let refused = tls.open(&origin, &key()).await.err().unwrap();
        assert!(refused.contains("eligible"), "{ip}: {refused}");
    }
}
