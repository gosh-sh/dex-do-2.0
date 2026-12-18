//! The daughter's TLS 1.3 listener: one connection identity per TLS connection, kept
//! across requests on it and released when it ends (Interfaces §4.3 "bound to the
//! checked TLS connection"), with its peer address.

use axum::{
    extract::{ConnectInfo, Request},
    routing::get,
    Router,
};
use http_body_util::{BodyExt, Empty};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sandbox_supervisor::{
    gateway::ConnectionId,
    serve::{serve, Transport},
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::net::{TcpListener, TcpStream};

async fn id(request: Request) -> String {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .unwrap();
    format!(
        "{} {}",
        request.extensions().get::<ConnectionId>().unwrap().0,
        peer.0
    )
}

/// The certificate a renewal replaces; the key stays the one Boot binds.
#[derive(Debug)]
struct Renewed(Mutex<Arc<CertifiedKey>>);

impl ResolvesServerCert for Renewed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn each_tls_connection_has_one_identity_released_at_its_end() {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let issue = || {
        rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap()
            .der()
            .clone()
    };
    let chain = [issue(), issue()];
    let key = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
    )
    .unwrap();
    let certified = |der: &rustls::pki_types::CertificateDer<'static>| {
        Arc::new(CertifiedKey::new(vec![der.clone()], key.clone()))
    };
    let certificates = Arc::new(Renewed(Mutex::new(certified(&chain[0]))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let closed = Arc::new(Mutex::new(Vec::new()));
    let seen = closed.clone();
    let router = Router::new().route("/id", get(id));
    tokio::spawn(serve(
        listener,
        Transport::new(certificates.clone()).unwrap(),
        router,
        move |c: ConnectionId| seen.lock().unwrap().push(c.0),
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    roots.add(chain[1].clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut ids = Vec::new();
    for served in &chain {
        let tcp = TcpStream::connect(address).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let tls = connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        // A renewal reaches every new connection (T §8.1).
        assert_eq!(&tls.get_ref().1.peer_certificates().unwrap()[0], served);
        *certificates.0.lock().unwrap() = certified(&chain[1]);
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        let task = tokio::spawn(connection);
        let mut on_this = Vec::new();
        for _ in 0..2 {
            let request = hyper::Request::get("/id")
                .header("host", "localhost")
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
            let response = sender.send_request(request).await.unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            on_this.push(String::from_utf8(body.to_vec()).unwrap());
        }
        assert_eq!(on_this[0], on_this[1], "one identity per connection");
        let (id, peer) = on_this[0].split_once(' ').unwrap();
        assert_eq!(peer, local.to_string());
        ids.push(id.to_owned());
        drop(sender);
        let _ = task.await;
    }
    assert_ne!(ids[0], ids[1]);
    for _ in 0..100 {
        if closed.lock().unwrap().len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let closed: Vec<String> = closed.lock().unwrap().iter().map(u64::to_string).collect();
    assert_eq!(closed, ids);
}

/// T §8.1, Interfaces §4.3: the daughter's listener speaks TLS 1.3 only; a client limited to
/// TLS 1.2 gets no connection and reaches no route.
#[tokio::test]
async fn a_tls12_client_is_refused() {
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let der = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap()
        .der()
        .clone();
    let key = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
    )
    .unwrap();
    let certificates = Arc::new(Renewed(Mutex::new(Arc::new(CertifiedKey::new(
        vec![der.clone()],
        key,
    )))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new().route("/id", get(id));
    tokio::spawn(serve(
        listener,
        Transport::new(certificates).unwrap(),
        router,
        |_: ConnectionId| {},
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(address).await.unwrap();
    assert!(connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .is_err());
}

/// Extensions X12: after a switch to a candidate key, exactly the connections from the answered
/// identity on complete their handshake with the candidate key's certificate; a connection
/// accepted before keeps the key it was accepted with.
#[tokio::test]
async fn a_switch_serves_the_candidate_key_from_the_answered_connection_on() {
    let issue = || {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let der = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap()
            .der()
            .clone();
        let key = rustls::crypto::ring::sign::any_supported_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
        )
        .unwrap();
        let certified = Arc::new(Renewed(Mutex::new(Arc::new(CertifiedKey::new(
            vec![der.clone()],
            key,
        )))));
        (der, certified)
    };
    let (current, current_key) = issue();
    let (candidate, candidate_key) = issue();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let transport = Transport::new(current_key.clone()).unwrap();
    let router = Router::new().route("/id", get(id));
    tokio::spawn(serve(
        listener,
        transport.clone(),
        router,
        |_: ConnectionId| {},
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(current.clone()).unwrap();
    roots.add(candidate.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // A connection accepted with the current key, before the switch.
    let before = TcpStream::connect(address).await.unwrap();
    // Until the listener accepted it as identity 0; a switch to the current key changes nothing.
    for _ in 0..100 {
        if transport.switch(current_key.clone()).unwrap() != ConnectionId(0) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        transport.switch(candidate_key.clone()).unwrap(),
        ConnectionId(1)
    );
    let before = connector
        .connect("localhost".try_into().unwrap(), before)
        .await
        .unwrap();
    assert_eq!(
        &before.get_ref().1.peer_certificates().unwrap()[0],
        &current
    );
    let after = connector
        .connect(
            "localhost".try_into().unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        &after.get_ref().1.peer_certificates().unwrap()[0],
        &candidate
    );
}

/// T §17 "TLS handshake | 10 s", reused by Security Protocol S5.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// T §17, Security Protocol S5: a client that sends nothing, or stops after part of its
/// ClientHello, is closed at the 10 s handshake bound and its connection identity is released.
#[tokio::test]
async fn a_stalled_handshake_is_closed_at_the_bound() {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let der = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap()
        .der()
        .clone();
    let key = rustls::crypto::ring::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
    )
    .unwrap();
    let certificates = Arc::new(Renewed(Mutex::new(Arc::new(CertifiedKey::new(
        vec![der],
        key,
    )))));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let closed = Arc::new(Mutex::new(Vec::new()));
    let seen = closed.clone();
    tokio::spawn(serve(
        listener,
        Transport::new(certificates).unwrap(),
        Router::new().route("/id", get(id)),
        move |c: ConnectionId| seen.lock().unwrap().push(c.0),
    ));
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
    let stall = |sent: Vec<u8>| async move {
        let started = std::time::Instant::now();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(&sent).await.unwrap();
        let mut buffer = [0; 64];
        let reading =
            async { while matches!(stream.read(&mut buffer).await, Ok(length) if length > 0) {} };
        let ended = tokio::time::timeout(
            HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(1),
            reading,
        )
        .await;
        (ended.is_ok(), started.elapsed())
    };
    // Both connections wait together, so the test takes the bound once.
    let (silent, partial) =
        tokio::join!(stall(Vec::new()), stall(hello[..hello.len() / 2].to_vec()));
    for (name, (ended, elapsed)) in [("silent", silent), ("partial ClientHello", partial)] {
        assert!(ended, "{name}: the connection is open after {elapsed:?}");
        assert!(
            elapsed >= HANDSHAKE_TIMEOUT,
            "{name}: closed after {elapsed:?}"
        );
    }
    for _ in 0..100 {
        if closed.lock().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mut released = closed.lock().unwrap().clone();
    released.sort_unstable();
    assert_eq!(released, [0, 1]);
}
