//! Technical sections 22.1 and 22.5: a control connection to the module or to a miner resumes no
//! TLS session and takes no 0-RTT data. The peer of the control resumes sessions and takes early
//! data, so that every refusal here is one of a client or server that could have had both.

use super::*;
use rustls::{
    pki_types::PrivateKeyDer, ClientConfig, ClientConnection, HandshakeKind, ServerConfig,
    ServerConnection,
};
use std::{
    io::{Read, Write},
    net::{TcpListener as Listener, TcpStream},
};
use tee_miner_provider_api::attested_tls::client_config;

/// The request that a client puts into its early data: on the module's API it would be an action.
const EARLY: &[u8] = b"POST /v1/recheck HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n";
/// The ClientHello extensions of RFC 8446 section 4.2.
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;

/// A client that keeps every session ticket and offers early data with it.
fn resuming_client() -> Arc<ClientConfig> {
    let mut config = client_config(None).unwrap();
    config.enable_early_data = true;
    Arc::new(config)
}

/// What one connection of `resuming_client` was, seen from the client.
#[derive(Debug, PartialEq)]
struct Exchange {
    kind: HandshakeKind,
    early_offered: bool,
    early_taken: bool,
}

const FULL: Exchange = Exchange {
    kind: HandshakeKind::Full,
    early_offered: false,
    early_taken: false,
};

/// Connects to `address`, sends `EARLY` as early data if `config` holds a ticket for it, and one
/// status request after the handshake. Reading the answer also takes in every ticket.
fn exchange(config: &Arc<ClientConfig>, address: SocketAddr) -> (Exchange, String) {
    let mut tcp = TcpStream::connect(address).unwrap();
    let mut tls = ClientConnection::new(config.clone(), "localhost".try_into().unwrap()).unwrap();
    let early_offered = match tls.early_data() {
        Some(mut early) => early.write(EARLY).unwrap() == EARLY.len(),
        None => false,
    };
    tls.complete_io(&mut tcp).unwrap();
    let seen = Exchange {
        kind: tls.handshake_kind().unwrap(),
        early_offered,
        early_taken: tls.is_early_data_accepted(),
    };
    let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
    stream
        .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut answer = Vec::new();
    // A server that ends the connection without a TLS close still has sent its whole answer.
    let _ = stream.read_to_end(&mut answer);
    (seen, String::from_utf8(answer).unwrap())
}

/// What the resuming peer saw on one connection: the extensions of the ClientHello as they were on
/// the wire, the early data that it took, and the head of the request after the handshake.
struct Seen {
    extensions: Vec<u16>,
    early: Vec<u8>,
    request: String,
}

/// Takes the next field of `bytes` with a length prefix of `width` bytes.
fn field<'a>(bytes: &mut &'a [u8], width: usize) -> &'a [u8] {
    let (length, rest) = bytes.split_at(width);
    let length = length
        .iter()
        .fold(0, |length, byte| length << 8 | usize::from(*byte));
    let (field, rest) = rest.split_at(length);
    *bytes = rest;
    field
}

/// The extension types of the ClientHello that `tcp` waits to give, read without taking it: the
/// record of RFC 8446 section 5.1 and the message of section 4.1.2.
fn hello_extensions(tcp: &TcpStream) -> Vec<u16> {
    let mut record = vec![0; 1 << 14];
    while tcp.peek(&mut record).unwrap() < 5
        || tcp.peek(&mut record).unwrap()
            < 5 + usize::from(u16::from_be_bytes([record[3], record[4]]))
    {
        std::thread::yield_now();
    }
    assert_eq!((record[0], record[5]), (22, 1), "a ClientHello");
    let mut hello = &record[5 + 4 + 2 + 32..];
    let (_session, _suites, _compression) = (
        field(&mut hello, 1),
        field(&mut hello, 2),
        field(&mut hello, 1),
    );
    let mut rest = field(&mut hello, 2);
    let mut types = vec![];
    while let [high, low, tail @ ..] = rest {
        types.push(u16::from_be_bytes([*high, *low]));
        rest = tail;
        field(&mut rest, 2);
    }
    types
}

/// Serves `connections` connections with tickets and early data and answers each request with 503.
/// It returns its address and what it will have seen.
fn resuming_peer(connections: usize) -> (SocketAddr, std::thread::JoinHandle<Vec<Seen>>) {
    let key = KeyPair::generate().unwrap();
    let names = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = names.self_signed(&key).unwrap().der().clone();
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.max_early_data_size = 1 << 14;
    let config = Arc::new(config);
    let listener = Listener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let serving = std::thread::spawn(move || {
        (0..connections)
            .map(|_| {
                let (mut tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                let extensions = hello_extensions(&tcp);
                let mut tls = ServerConnection::new(config.clone()).unwrap();
                tls.complete_io(&mut tcp).unwrap();
                let mut early = vec![];
                if let Some(mut data) = tls.early_data() {
                    data.read_to_end(&mut early).unwrap();
                }
                let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
                let mut request = vec![];
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0; 1024];
                    let length = stream.read(&mut chunk).unwrap();
                    assert_ne!(length, 0, "a whole request head");
                    request.extend_from_slice(&chunk[..length]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 503 Synthetic\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .unwrap();
                tls.send_close_notify();
                tls.complete_io(&mut tcp).unwrap();
                // The client closes, so that no reset overtakes the tickets and the answer.
                let _ = std::io::copy(&mut tcp, &mut std::io::sink());
                Seen {
                    extensions,
                    early,
                    request: String::from_utf8_lossy(&request).into_owned(),
                }
            })
            .collect()
    });
    (address, serving)
}

/// The server of the module, and the one of the miner's operator API, which serves with the same
/// `Core`: a client gets a full handshake although it asks for a session, and the action in its
/// early data never reaches the API.
#[tokio::test]
async fn the_module_and_miner_api_resume_no_session_and_take_no_early_data() {
    let module = serve_module(Arc::new(FixtureAttestor::default())).await;
    let core = tee_miner::core::Core::with_tls(Arc::new(FixtureAttestor::default())).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let miner = listener.local_addr().unwrap();
    let actions = Arc::new(AtomicUsize::new(0));
    let counted = actions.clone();
    let router = axum::Router::new()
        .route("/v1/status", axum::routing::get(|| async { "ready" }))
        .route(
            "/v1/recheck",
            axum::routing::post(move || async move {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
        );
    let serving = tokio::spawn(async move { core.serve_tls(listener, router).await });
    let addresses = [module.address, miner];
    tokio::task::spawn_blocking(move || {
        for address in addresses {
            // The control: with a ticket this client resumes, and its early data is taken.
            let (peer, seen) = resuming_peer(2);
            let client = resuming_client();
            assert_eq!(exchange(&client, peer).0, FULL);
            let resumed = Exchange {
                kind: HandshakeKind::Resumed,
                early_offered: true,
                early_taken: true,
            };
            assert_eq!(exchange(&client, peer).0, resumed);
            assert_eq!(seen.join().unwrap()[1].early, EARLY);
            // The same client has another ticket for this name and offers the same here.
            let (refused, answer) = exchange(&client, address);
            let refused_early = Exchange {
                early_offered: true,
                ..FULL
            };
            assert_eq!(refused, refused_early);
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            // No connection gives a ticket: the next one has none to offer.
            let client = resuming_client();
            for _ in 0..2 {
                let (seen, answer) = exchange(&client, address);
                assert_eq!(seen, FULL);
                assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(actions.load(Ordering::SeqCst), 0);
    assert!(module._console.requests.lock().unwrap().is_empty());
    assert!(!serving.is_finished());
    serving.abort();
}

/// The module's connection to a miner: each certification attempt is a whole handshake that asks
/// for no session and has no early data, although the peer gives tickets and takes early data.
#[tokio::test]
async fn the_module_offers_a_miner_no_session_and_no_early_data() {
    let (peer, seen) = resuming_peer(4);
    let transport = crate::HttpsMinerTransport::new(None, None).unwrap();
    for nonce in [[0x5a; 32], [0x5b; 32]] {
        let refused = transport.attest(peer, nonce).await.err();
        assert_eq!(refused.as_deref(), Some("miner unavailable"));
    }
    let seen = tokio::task::spawn_blocking(move || {
        // The control: a client that wants a session asks for one on its second connection.
        let client = resuming_client();
        assert_eq!(exchange(&client, peer).0, FULL);
        assert_eq!(exchange(&client, peer).0.kind, HandshakeKind::Resumed);
        seen.join().unwrap()
    })
    .await
    .unwrap();
    let offers: Vec<_> = seen
        .iter()
        .map(|connection| {
            [PRE_SHARED_KEY, EARLY_DATA].map(|kind| connection.extensions.contains(&kind))
        })
        .collect();
    assert_eq!(
        offers,
        [[false; 2], [false; 2], [false; 2], [true; 2]],
        "the module's two connections, then the two of the control"
    );
    for connection in &seen[..2] {
        assert!(connection.request.starts_with("POST /v1/attest HTTP/1.1"));
        assert!(connection.early.is_empty());
    }
}
