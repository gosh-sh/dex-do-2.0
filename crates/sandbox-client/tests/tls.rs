//! Interfaces §§4.3, 5: the real TLS 1.3 connection validates the certificate for the IP
//! literal under the configured roots, reports the actual leaf key, keeps every exchange on the
//! one connection and never follows a redirect.

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use sandbox_client::connection::{call, Tls};
use sandbox_records::canon::Origin;
use sandbox_records::crypto::sha256;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct Pki {
    root: Vec<u8>,
    leaf: Vec<u8>,
    key: Vec<u8>,
    spki: Vec<u8>,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    Pki {
        root: ca.der().to_vec(),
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
async fn one_validated_connection_with_its_actual_key_and_no_redirects() {
    let pki = pki();
    let (address, accepted) = serve(&pki).await;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut exchange = Tls::new(std::slice::from_ref(&pki.root))
        .unwrap()
        .open_at(address, ip)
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

#[tokio::test]
async fn a_certificate_outside_the_roots_or_for_another_ip_is_refused() {
    let pki = pki();
    let (address, _) = serve(&pki).await;
    let other = self::pki();
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(Tls::new(&[other.root])
        .unwrap()
        .open_at(address, ip)
        .await
        .is_err());
    let wrong_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    assert!(Tls::new(std::slice::from_ref(&pki.root))
        .unwrap()
        .open_at(address, wrong_ip)
        .await
        .is_err());
}

/// Interfaces §4.3 and T §8.1: TLS 1.3 only; a server without it is refused.
#[tokio::test]
async fn a_server_without_tls13_is_refused() {
    let pki = pki();
    let (address, accepted) = serve_versions(&pki, &[&rustls::version::TLS12]).await;
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(Tls::new(std::slice::from_ref(&pki.root))
        .unwrap()
        .open_at(address, ip)
        .await
        .is_err());
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Interfaces §2 and T §8.1: the Origin path dials only an eligible public address; a private,
/// loopback, link-local or documentation address is refused before any connection.
#[tokio::test]
async fn an_origin_without_an_eligible_public_address_is_refused() {
    let pki = pki();
    let tls = Tls::new(std::slice::from_ref(&pki.root)).unwrap();
    for ip in [
        "10.0.0.5",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.7",
        "::1",
        "fe80::1",
    ] {
        let origin = Origin(ip.parse().unwrap());
        let refused = tls.open(&origin).await.err().unwrap();
        assert!(refused.contains("eligible"), "{ip}: {refused}");
    }
}
