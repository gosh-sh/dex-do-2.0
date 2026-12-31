//! The connections of the operator HTTPS listener (technical section 17). None
//! is closed for its age: a slow handshake, request head, request body, handler
//! or reader is served to its end. At a full table a new connection takes the
//! place of the one from which no byte has come for the longest.

use super::*;
use crate::tls;
use rustls::{pki_types::ServerName, server::ResolvesServerCert};
use std::net::SocketAddr;
use tokio::{io::AsyncRead, net::TcpStream, sync::watch};

/// A pause of a slow peer or handler.
const PAUSE: Duration = Duration::from_millis(300);
/// The bound of one awaited step of a test; no bound of the miner.
const BOUND: Duration = Duration::from_secs(20);
/// The size of the large response, far more than socket buffers hold.
const LARGE: usize = 32 << 20;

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
    certificates: Arc<dyn ResolvesServerCert>,
    table: usize,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, receiver) = watch::channel(false);
    tokio::spawn(tls::serve_with(
        listener,
        router,
        certificates,
        receiver,
        table,
    ));
    (address, stop)
}

async fn connect_tls(
    address: SocketAddr,
    certificate: &CertificateDer<'static>,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    tls_over(TcpStream::connect(address).await.unwrap(), certificate).await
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

/// The bytes received until the server closed the connection.
async fn until_closed(stream: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    let reading = async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(length) => received.extend_from_slice(&buffer[..length]),
            }
        }
    };
    tokio::time::timeout(BOUND, reading)
        .await
        .expect("the connection must end");
    received
}

/// `POST /v1/slow` answers late; `GET /v1/large` answers more than the socket
/// buffers hold.
fn router() -> axum::Router {
    axum::Router::new()
        .route(
            "/v1/slow",
            axum::routing::post(|body: Bytes| async move {
                tokio::time::sleep(PAUSE).await;
                format!("received {}", body.len())
            }),
        )
        .route(
            "/v1/large",
            axum::routing::get(|| async { vec![b'x'; LARGE] }),
        )
}

const REQUEST: &[u8] =
    b"POST /v1/slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n0123456789";
const LARGE_REQUEST: &[u8] = b"GET /v1/large HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// Whether the peer has closed `stream`, which has nothing more to read.
async fn closed(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    let mut buffer = [0; 64];
    tokio::time::timeout(PAUSE, stream.read(&mut buffer))
        .await
        .is_ok_and(|read| !matches!(read, Ok(length) if length > 0))
}

/// A request whose body never comes is not a running request.
#[tokio::test]
async fn heads_without_their_bodies_do_not_hold_the_table() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router(), certificates, 1).await;
    let mut silent = connect_tls(address, &certificate).await;
    silent
        .write_all(&REQUEST[..REQUEST.len() - 10])
        .await
        .unwrap();
    tokio::time::sleep(PAUSE).await;
    for _ in 0..3 {
        let mut next = connect_tls(address, &certificate).await;
        let _ = next.write_all(REQUEST).await;
        assert!(until_closed(&mut next).await.ends_with(b"received 10"));
    }
}

/// A client that pauses in the handshake, the head and the body, and whose
/// answer comes late, gets its answer.
#[tokio::test]
async fn a_slow_request_is_served_to_its_end() {
    let (certificate, certificates) = certificate();
    let (secure, _stop) = start(router(), certificates, 1).await;
    // Before the ClientHello.
    let silent = TcpStream::connect(secure).await.unwrap();
    tokio::time::sleep(PAUSE).await;
    let mut stream = tls_over(silent, &certificate).await;
    for piece in REQUEST.chunks(25) {
        stream.write_all(piece).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(PAUSE).await;
    }
    let answer = until_closed(&mut stream).await;
    assert!(answer.ends_with(b"received 10"));
}

/// A reader that pauses gets the whole response.
#[tokio::test]
async fn a_slow_reader_gets_the_whole_response() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router(), certificates, 1).await;
    let mut stream = connect_tls(address, &certificate).await;
    stream.write_all(LARGE_REQUEST).await.unwrap();
    stream.flush().await.unwrap();
    let mut first = [0; 1024];
    let mut received = 0;
    for _ in 0..3 {
        received += stream.read(&mut first).await.unwrap();
        tokio::time::sleep(PAUSE).await;
    }
    received += until_closed(&mut stream).await.len();
    assert!(received > LARGE);
}

/// Pipelined requests get one answer, and the connection ends.
#[tokio::test]
async fn pipelined_requests_get_one_answer() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router(), certificates, 1).await;
    let mut stream = connect_tls(address, &certificate).await;
    stream.write_all(&REQUEST.repeat(2)).await.unwrap();
    stream.flush().await.unwrap();
    let answer = String::from_utf8(until_closed(&mut stream).await).unwrap();
    assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");
}

/// While there is room nobody is closed. At a full table the connection silent
/// for the longest gives way to the new one: first the one that never sent a
/// byte, then a peer that stopped reading its response, never the one that has
/// just sent a piece of its request.
#[tokio::test]
async fn at_a_full_table_the_longest_silent_connection_gives_way() {
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router(), certificates, 3).await;
    let (head, body) = REQUEST.split_at(60);
    let mut working = connect_tls(address, &certificate).await;
    let mut silent = connect_tls(address, &certificate).await;
    let mut stuck = connect_tls(address, &certificate).await;
    tokio::time::sleep(PAUSE).await;
    stuck.write_all(LARGE_REQUEST).await.unwrap();
    tokio::time::sleep(PAUSE).await;
    working.write_all(head).await.unwrap();
    assert!(!closed(&mut silent).await, "closed while there is room");
    for turn in 0..2 {
        let mut next = connect_tls(address, &certificate).await;
        next.write_all(REQUEST).await.unwrap();
        if turn == 0 {
            assert!(closed(&mut silent).await, "the silent one keeps its place");
            // The next connection finds the table full again.
            let _ = next.read(&mut [0; 1]).await;
            let answer = until_closed(&mut next).await;
            assert!(answer.ends_with(b"received 10"));
            silent = connect_tls(address, &certificate).await;
            tokio::time::sleep(PAUSE).await;
        } else {
            let answer = until_closed(&mut next).await;
            assert!(answer.ends_with(b"received 10"));
        }
    }
    let cut = until_closed(&mut stuck).await;
    assert!(cut.len() < LARGE, "the stuck reader keeps its place");
    assert!(!closed(&mut silent).await, "a newer connection was closed");
    working.write_all(body).await.unwrap();
    let answer = until_closed(&mut working).await;
    assert!(answer.ends_with(b"received 10"));
}

#[tokio::test]
async fn a_running_handler_keeps_its_connection_at_a_full_table() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let ready = entered.clone();
    let release = Arc::new(tokio::sync::Notify::new());
    let resume = release.clone();
    let router = axum::Router::new().route(
        "/v1/slow",
        axum::routing::post(move |_: Bytes| async move {
            ready.notify_one();
            resume.notified().await;
            "finished"
        }),
    );
    let (certificate, certificates) = certificate();
    let (address, _stop) = start(router, certificates, 1).await;
    let mut running = connect_tls(address, &certificate).await;
    running.write_all(REQUEST).await.unwrap();
    tokio::time::timeout(BOUND, entered.notified())
        .await
        .unwrap();
    let mut next = TcpStream::connect(address).await.unwrap();
    let refused = closed(&mut next).await;
    release.notify_one();
    assert!(until_closed(&mut running).await.ends_with(b"finished"));
    assert!(refused);
}
