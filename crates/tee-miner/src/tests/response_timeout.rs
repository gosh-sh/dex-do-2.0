//! The response phase of the operator HTTPS and HTTP-01 listeners. A peer
//! that pipelines requests, never reads, or reads a large response slowly is
//! disconnected within the bound after its response starts, so the server
//! closes its descriptor; a handler may take several bounds before the first
//! response byte. The production HTTP-01 server answers only the active
//! challenge.

use super::*;
use crate::{acme, tls};
use rustls::{pki_types::ServerName, server::ResolvesServerCert};
use std::{net::SocketAddr, time::Instant};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpSocket, TcpStream},
    sync::watch,
};

/// The test bound; production uses 30 s.
const BOUND: Duration = Duration::from_secs(1);

/// A self-signed `localhost` certificate and a resolver presenting it.
fn certificate() -> (CertificateDer<'static>, Arc<dyn ResolvesServerCert>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = generated.cert.der().clone();
    let key = rustls::crypto::ring::sign::any_supported_type(
        &PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let key = rustls::sign::CertifiedKey::new(vec![certificate.clone()], key);
    (
        certificate,
        Arc::new(rustls::sign::SingleCertAndKey::from(key)),
    )
}

async fn start(
    router: axum::Router,
    certificates: Option<Arc<dyn ResolvesServerCert>>,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    tokio::spawn(tls::serve_with(
        listener,
        router,
        certificates,
        receiver,
        BOUND,
    ));
    (address, stop)
}

/// A client socket with a 4 KiB receive buffer: once the peer stops reading,
/// it advertises a zero window.
async fn small_window(address: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(address).await.unwrap()
}

async fn tls_over(
    stream: TcpStream,
    certificate: &CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap()
}

/// Whether the server still has a descriptor open for its socket of the
/// connection from `client`. `/proc/net/tcp` shows a nonzero inode for a
/// socket until its process closes it; a closed socket the kernel still
/// delivers or resets shows inode 0.
fn server_holds(server: SocketAddr, client: SocketAddr) -> bool {
    let local = format!("0100007F:{:04X}", server.port());
    let remote = format!("0100007F:{:04X}", client.port());
    std::fs::read_to_string("/proc/net/tcp")
        .unwrap()
        .lines()
        .skip(1)
        .any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[1] == local && fields[2] == remote && fields[9] != "0"
        })
}

/// Sends `count` pipelined copies of `request`, whose responses together
/// exceed the socket buffers, and never reads; three bounds later the server
/// must have let the connection go.
async fn assert_pipelining_peer_is_dropped(
    stream: impl AsyncRead + AsyncWrite + Send + 'static,
    server: SocketAddr,
    client: SocketAddr,
    request: &[u8],
    count: usize,
) {
    let (_reader, mut writer) = tokio::io::split(stream);
    let requests = request.repeat(count);
    let writing = tokio::spawn(async move {
        if writer.write_all(&requests).await.is_ok() {
            let _ = writer.flush().await;
        }
        writer
    });
    tokio::time::sleep(BOUND * 3).await;
    assert!(
        !server_holds(server, client),
        "the server still holds a pipelining peer that never reads"
    );
    writing.abort();
}

#[tokio::test]
async fn tls_listener_drops_a_pipelining_peer_that_never_reads() {
    let harness = Harness::start().await;
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(harness.miner.clone().operator_router(), Some(certificates)).await;
    let stream = small_window(address).await;
    let client = stream.local_addr().unwrap();
    let stream = tls_over(stream, &certificate).await;
    assert_pipelining_peer_is_dropped(
        stream,
        address,
        client,
        b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        6000,
    )
    .await;
}

#[tokio::test]
async fn http01_listener_drops_a_pipelining_peer_that_never_reads() {
    let (address, _stop) = start(acme::ChallengeState::new().router(), None).await;
    let stream = small_window(address).await;
    let client = stream.local_addr().unwrap();
    assert_pipelining_peer_is_dropped(
        stream,
        address,
        client,
        b"GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: localhost\r\n\r\n",
        60000,
    )
    .await;
}

/// The size of the test-only large response, far more than socket buffers
/// hold.
const LARGE: usize = 32 << 20;

fn large_router() -> axum::Router {
    axum::Router::new().route(
        "/v1/large",
        axum::routing::get(|| async { vec![b'x'; LARGE] }),
    )
}

/// Requests the large response over TLS from a small-window client and reads
/// its first bytes. Returns the stream, the client address, the bytes read
/// and the time they arrived.
async fn request_large(
    server: SocketAddr,
    certificate: &CertificateDer<'static>,
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    SocketAddr,
    usize,
    Instant,
) {
    let stream = small_window(server).await;
    let client = stream.local_addr().unwrap();
    let mut stream = tls_over(stream, certificate).await;
    stream
        .write_all(b"GET /v1/large HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut buffer = [0; 1024];
    let received = stream.read(&mut buffer).await.unwrap();
    assert!(received > 0);
    (stream, client, received, Instant::now())
}

#[tokio::test]
async fn tls_listener_drops_a_slow_reader_a_bound_after_the_response_starts() {
    let (certificate, certificates) = certificate();
    let (server, _stop) = start(large_router(), Some(certificates)).await;
    let (mut stream, client, mut received, first_byte) = request_large(server, &certificate).await;
    let mut buffer = vec![0; 1024];
    let mut early = None;
    // About 100 KiB/s, far slower than the server could write.
    while first_byte.elapsed() < BOUND * 3 {
        if early.is_none() && first_byte.elapsed() >= BOUND / 4 {
            early = Some(server_holds(server, client));
        }
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(length) => received += length,
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(early, Some(true), "the response is served within the bound");
    assert!(
        !server_holds(server, client),
        "the server still serves a slow reader after the bound"
    );
    buffer.resize(1 << 16, 0);
    let drained = tokio::time::timeout(BOUND * 10, async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(length) => received += length,
            }
        }
    })
    .await;
    assert!(drained.is_ok(), "the connection must end");
    assert!(received < LARGE, "the response must be cut off");
}

#[tokio::test]
async fn tls_listener_drops_a_peer_that_stops_reading_a_bound_after_the_response_starts() {
    let (certificate, certificates) = certificate();
    let (server, _stop) = start(large_router(), Some(certificates)).await;
    let (_stream, client, _, first_byte) = request_large(server, &certificate).await;
    tokio::time::sleep(BOUND / 4).await;
    assert!(
        server_holds(server, client),
        "the response is served within the bound"
    );
    tokio::time::sleep_until((first_byte + BOUND * 3).into()).await;
    assert!(
        !server_holds(server, client),
        "the server still holds a peer that stopped reading"
    );
}

#[tokio::test]
async fn tls_listener_delivers_a_response_that_starts_several_bounds_late() {
    const SIZE: usize = 1 << 20;
    let router = axum::Router::new()
        .route("/v1/fast", axum::routing::get(|| async { "fast" }))
        .route(
            "/v1/late",
            axum::routing::get(|| async {
                tokio::time::sleep(BOUND * 3).await;
                vec![b'y'; SIZE]
            }),
        );
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router, Some(certificates)).await;
    // A pooling client sends the late request on the connection of the fast
    // one if the server keeps it open; no earlier response may start a bound
    // that cuts the late one.
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .resolve("localhost", address)
        .timeout(BOUND * 10)
        .build()
        .unwrap();
    let url = |path: &str| format!("https://localhost:{}{path}", address.port());
    let fast = client.get(url("/v1/fast")).send().await.unwrap();
    assert_eq!(fast.text().await.unwrap(), "fast");
    let started = Instant::now();
    let late = client.get(url("/v1/late")).send().await.unwrap();
    assert_eq!(late.status(), 200);
    assert_eq!(late.bytes().await.unwrap().len(), SIZE);
    assert!(started.elapsed() >= BOUND * 3);
}

#[tokio::test]
async fn production_http01_server_answers_only_the_active_challenge() {
    let challenges = acme::ChallengeState::new();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, receiver) = watch::channel(false);
    tokio::spawn(tls::serve_http(
        listener,
        challenges.clone().router(),
        receiver,
    ));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let token = "synthetic-token_01_abcdefghijklmno";
    let path = format!("http://{address}/.well-known/acme-challenge/{token}");
    assert_eq!(client.get(&path).send().await.unwrap().status(), 404);
    let guard = challenges.activate(token, &"A".repeat(43)).unwrap();
    let response = client.get(&path).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()[reqwest::header::CONTENT_TYPE],
        "text/plain"
    );
    assert_eq!(
        response.text().await.unwrap(),
        format!("{token}.{}", "A".repeat(43))
    );
    for method in [
        reqwest::Method::POST,
        reqwest::Method::HEAD,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
    ] {
        assert_eq!(
            client.request(method, &path).send().await.unwrap().status(),
            404
        );
    }
    for other in [
        "/v1/status".to_owned(),
        "/".to_owned(),
        "/.well-known/acme-challenge/other".to_owned(),
        format!("/.well-known/acme-challenge/{token}?x=1"),
    ] {
        let url = format!("http://{address}{other}");
        assert_eq!(client.get(url).send().await.unwrap().status(), 404);
    }
    drop(guard);
    assert_eq!(client.get(&path).send().await.unwrap().status(), 404);
}
