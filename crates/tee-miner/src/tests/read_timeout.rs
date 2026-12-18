//! Request read bounds of the operator HTTPS and HTTP-01 listeners. A
//! connection is closed without a response when its request head, or the
//! request body after that head, does not arrive within the bound; a handler
//! that answers a complete request slowly is not bounded. A TLS connection is
//! also closed at the handshake bound. The response transfer bound is tested
//! in `response_timeout`. The HTTP-01 listener also survives descriptor
//! exhaustion; `tests/descriptor_exhaustion.rs` tests the operator API.

use super::*;
use crate::{acme, tls};
use rustls::{pki_types::ServerName, server::ResolvesServerCert};
use std::{net::SocketAddr, time::Instant};
use tokio::{io::AsyncRead, net::TcpStream, sync::watch};

/// The test bound; production uses 30 s.
const READ_TIMEOUT: Duration = Duration::from_secs(1);

/// Technical section 17: "Operator API on TCP 8700 (miner and deployment
/// module) and HTTP-01 on TCP 80: TLS handshake, request head, request body,
/// response | 10 s; 30 s; 30 s after the head; 30 s after the handler returns
/// the response". The handshake bound is the production one.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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
        READ_TIMEOUT,
    ));
    (address, stop)
}

async fn connect_tls(
    address: SocketAddr,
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
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap()
}

/// The bytes received until the server closed the connection, or `None` if
/// the connection is still open long after the bound.
async fn until_closed(stream: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut received = Vec::new();
    let mut buffer = [0; 1024];
    let reading = async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(length) => received.extend_from_slice(&buffer[..length]),
            }
        }
    };
    tokio::time::timeout(READ_TIMEOUT * 6, reading).await.ok()?;
    Some(received)
}

/// Answers `POST /v1/slow` three bounds after it has read the whole body.
fn slow_router() -> axum::Router {
    axum::Router::new().route(
        "/v1/slow",
        axum::routing::post(|body: Bytes| async move {
            tokio::time::sleep(READ_TIMEOUT * 3).await;
            format!("received {}", body.len())
        }),
    )
}

#[tokio::test]
async fn tls_listener_closes_a_connection_without_a_complete_request_head() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(slow_router(), Some(certificates)).await;
    for head in [&b""[..], b"POST /v1/slow HTTP/1.1\r\nHost: localhost\r\n"] {
        let started = Instant::now();
        let mut stream = connect_tls(address, &certificate).await;
        stream.write_all(head).await.unwrap();
        stream.flush().await.unwrap();
        let received = until_closed(&mut stream)
            .await
            .expect("a connection without a complete request head must be closed");
        assert!(started.elapsed() >= READ_TIMEOUT, "closed before the bound");
        assert!(received.is_empty(), "an incomplete head gets no response");
    }
}

/// Whether the listener at `address` closed a connection that sent only
/// `sent`, within a second after the handshake bound, and when.
async fn handshake_closed(address: SocketAddr, sent: &[u8]) -> (bool, Duration) {
    let started = Instant::now();
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(sent).await.unwrap();
    let mut buffer = [0; 64];
    let reading =
        async { while matches!(stream.read(&mut buffer).await, Ok(length) if length > 0) {} };
    let closed = tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(1), reading).await;
    (closed.is_ok(), started.elapsed())
}

/// Technical section 17: a TLS connection that sends nothing, or stops after
/// part of its ClientHello, is closed at the 10 s handshake bound.
#[tokio::test]
async fn tls_listener_closes_a_connection_whose_handshake_stalls_at_the_bound() {
    let (_, certificates) = certificate();
    let (address, _stop) = start(slow_router(), Some(certificates)).await;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
        .unwrap()
        .write_tls(&mut hello)
        .unwrap();
    // Both connections wait together, so the test takes the bound once.
    let (silent, partial) = tokio::join!(
        handshake_closed(address, b""),
        handshake_closed(address, &hello[..hello.len() / 2])
    );
    for (name, (closed, elapsed)) in [("silent", silent), ("partial ClientHello", partial)] {
        assert!(closed, "{name}: the connection is open after {elapsed:?}");
        assert!(
            elapsed >= HANDSHAKE_TIMEOUT,
            "{name}: closed after {elapsed:?}"
        );
    }
}

#[tokio::test]
async fn http01_listener_closes_a_connection_without_a_complete_request_head() {
    let (address, _stop) = start(acme::ChallengeState::new().router(), None).await;
    for head in [
        &b""[..],
        b"GET /.well-known/acme-challenge/token HTTP/1.1\r\nHost: localhost\r\n",
    ] {
        let started = Instant::now();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(head).await.unwrap();
        let received = until_closed(&mut stream)
            .await
            .expect("a connection without a complete request head must be closed");
        assert!(started.elapsed() >= READ_TIMEOUT, "closed before the bound");
        assert!(received.is_empty(), "an incomplete head gets no response");
    }
}

/// Technical section 17: "Retry after a failed `accept`, for example
/// descriptor exhaustion | 1 s; the server keeps running". The HTTP-01
/// listener survives `accept` failing with `EMFILE` and, once descriptors are
/// free, serves the waiting connection at the 1 s retry. The test lowers the
/// process descriptor limit, so it runs in a child process of its own.
#[tokio::test]
async fn http01_listener_survives_descriptor_exhaustion_and_serves_again() {
    use std::os::{fd::AsRawFd, unix::net::UnixDatagram};
    const CHILD: &str = "TEE_MINER_TEST_HTTP01_EMFILE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::read_timeout::http01_listener_survives_descriptor_exhaustion_and_serves_again",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_stop, stop) = watch::channel(false);
    let router = acme::ChallengeState::new().router();
    let serving = tokio::spawn(tls::serve_http(listener, router, stop));
    let mut original = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
        0
    );
    // The probe holds the lowest free descriptor, so a soft limit just above it
    // leaves exactly the probe's descriptor for the client connection below.
    let probe = UnixDatagram::unbound().unwrap();
    let lowered = libc::rlimit {
        rlim_cur: probe.as_raw_fd() as libc::rlim_t + 1,
        rlim_max: original.rlim_max,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
    drop(probe);
    // The server cannot accept this connection: `accept` fails with EMFILE.
    // Its request waits in the socket until the server accepts it.
    let started = Instant::now();
    let mut pending = TcpStream::connect(address).await.unwrap();
    pending
        .write_all(b"GET /.well-known/acme-challenge/absent HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    // Within the first retry interval, after the failed `accept`.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!serving.is_finished(), "the server stopped on EMFILE");
    assert_eq!(
        UnixDatagram::unbound().unwrap_err().raw_os_error(),
        Some(libc::EMFILE),
        "the process must stay out of descriptors while the server waits"
    );
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &original) },
        0
    );
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), pending.read_to_end(&mut response))
        .await
        .expect("the waiting connection is never served")
        .unwrap();
    let served = started.elapsed();
    assert!(
        response.starts_with(b"HTTP/1.1 404"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    // The test's own window above the 1 s retry; no bound of the miner.
    assert!(
        (Duration::from_secs(1)..Duration::from_secs(2)).contains(&served),
        "the waiting connection was served after {served:?}"
    );
    assert!(!serving.is_finished());
}

#[tokio::test]
async fn tls_listener_closes_a_connection_whose_request_body_stalls() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(slow_router(), Some(certificates)).await;
    let started = Instant::now();
    let mut stream = connect_tls(address, &certificate).await;
    stream
        .write_all(b"POST /v1/slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n12345")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let received = until_closed(&mut stream)
        .await
        .expect("a stalled request body must not hold the connection");
    assert!(started.elapsed() >= READ_TIMEOUT, "closed before the bound");
    assert!(received.is_empty(), "a late body gets no response");
}

#[tokio::test]
async fn tls_listener_answers_a_complete_request_with_a_slow_response() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(slow_router(), Some(certificates)).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .resolve("localhost", address)
        .timeout(READ_TIMEOUT * 10)
        .build()
        .unwrap();
    let started = Instant::now();
    let response = client
        .post(format!("https://localhost:{}/v1/slow", address.port()))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "received 7");
    assert!(
        started.elapsed() >= READ_TIMEOUT * 3,
        "the response outlasts the bound"
    );
}
