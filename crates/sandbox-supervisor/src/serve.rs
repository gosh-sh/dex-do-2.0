//! The daughter's attested TLS service at its endpoint (GOSH Sandbox §3; Interfaces §4).
//!
//! TLS 1.3 only, for the clients with a known key (Interfaces §4), with the key whose SPKI digest
//! Boot binds, under the self-signed certificate that `certificates` resolves (T §8.1). Every TLS
//! connection gets
//! one fresh [`ConnectionId`], kept by all requests on it, so a challenge, a live
//! appraisal and an access token stay bound to the actual connection that proved them
//! (Interfaces §4.3); `closed` releases them when the connection ends. Each request also
//! carries the connection's peer address as [`ConnectInfo`].
//!
//! A transport replacement (Extensions X12) generates a new key inside this daughter and
//! [`Transport::switch`]es to it: each connection completes its handshake with the key and
//! certificate current when it was accepted, so exactly the connections from the answered
//! identity on prove possession of the candidate key.

use crate::{
    authority::Authority,
    gateway::{ConnectionId, TokenIssued},
    lease::Lease,
};
use axum::{extract::ConnectInfo, serve::Listener};
use rustls::server::{danger::ClientCertVerifier, ResolvesServerCert};
use std::{
    collections::VecDeque,
    convert::Infallible,
    future::{pending, Future},
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::{AbortHandle, JoinSet},
};
use tower::ServiceExt;

/// The TLS configuration new connections get, and the identity of the next connection.
/// `clients` knows the clients that get one (Interfaces §4).
pub struct Transport {
    clients: Arc<dyn ClientCertVerifier>,
    state: Mutex<(Arc<rustls::ServerConfig>, u64)>,
}

impl Transport {
    pub fn new(
        certificates: Arc<dyn ResolvesServerCert>,
        clients: Arc<dyn ClientCertVerifier>,
    ) -> Result<Arc<Self>, String> {
        let config = config(certificates, clients.clone())?;
        Ok(Arc::new(Self {
            clients,
            state: Mutex::new((config, 0)),
        }))
    }

    /// Serves every connection accepted from now on with `certificates`; answers the first
    /// of them. Every connection from that identity on, and none before it, completes its
    /// handshake with them.
    pub fn switch(
        &self,
        certificates: Arc<dyn ResolvesServerCert>,
    ) -> Result<ConnectionId, String> {
        let config = config(certificates, self.clients.clone())?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = config;
        Ok(ConnectionId(state.1))
    }

    /// The configuration of one accepted connection and its identity.
    fn accept(&self) -> (Arc<rustls::ServerConfig>, ConnectionId) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let connection = ConnectionId(state.1);
        state.1 += 1;
        (state.0.clone(), connection)
    }
}

fn config(
    certificates: Arc<dyn ResolvesServerCert>,
    clients: Arc<dyn ClientCertVerifier>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "cannot configure TLS")?
    .with_client_cert_verifier(clients)
    .with_cert_resolver(certificates);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No resumption: every connection completes a full handshake with the bound key and a known one.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

pub async fn serve<L: Listener<Addr = SocketAddr>>(
    listener: L,
    transport: Arc<Transport>,
    router: axum::Router,
    closed: impl Fn(ConnectionId) + Send + Sync + 'static,
) -> Result<(), String> {
    let budget = own_budget();
    serve_until(listener, transport, router, closed, pending(), budget).await;
    Ok(())
}

/// The listening socket of the endpoint, with the kernel's keep-alive at the kernel's own times.
/// Each accepted connection inherits it, so one whose peer is gone without a close ends and does
/// not hold its place (Security Protocol S5) for ever.
pub async fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(address).await?;
    rustix::net::sockopt::set_socket_keepalive(&listener, true)?;
    Ok(listener)
}

/// Security Protocol S6: close the public listener and its connections upon terminal stop, then
/// complete local teardown or return a machine error.
pub async fn serve_lease<L: Listener<Addr = SocketAddr>>(
    listener: L,
    transport: Arc<Transport>,
    router: axum::Router,
    lease: Arc<Lease>,
) -> Result<(), String> {
    let connections = lease.clone();
    serve_until(
        listener,
        transport,
        router,
        move |connection| connections.connection_closed(connection),
        lease.stopping(),
        own_budget(),
    )
    .await;
    lease.finish_shutdown().await
}

async fn serve_until<L: Listener<Addr = SocketAddr>>(
    mut listener: L,
    transport: Arc<Transport>,
    router: axum::Router,
    closed: impl Fn(ConnectionId) + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
    budget: usize,
) {
    let closed = Arc::new(closed);
    let held = Arc::new(AtomicUsize::new(0));
    let mut connections = JoinSet::new();
    // The connections without a finished TLS handshake, the oldest first.
    let mut unfinished: VecDeque<(Arc<AtomicBool>, AbortHandle)> = VecDeque::new();
    tokio::pin!(stop);
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            () = &mut stop => break,
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        unfinished.retain(|(waits, _)| waits.load(Ordering::SeqCst));
        let mut slot = Held::admit(&held, budget);
        // Security Protocol S5: at a full table the oldest connection that has not finished its
        // handshake gives way. No time ends one.
        while slot.is_none() {
            let Some((waits, oldest)) = unfinished.pop_front() else {
                break;
            };
            if waits.swap(false, Ordering::SeqCst) {
                oldest.abort();
                connections.join_next().await;
            }
            slot = Held::admit(&held, budget);
        }
        let Some(slot) = slot else {
            // Security Protocol S5 "exhausted pool": closed unread, so the connections
            // already held keep the descriptors their requests need.
            drop(stream);
            continue;
        };
        let (config, connection) = transport.accept();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let router = router.clone();
        let close = CloseConnection {
            connection,
            closed: closed.clone(),
        };
        let waits = Arc::new(AtomicBool::new(true));
        let handshake = waits.clone();
        let task = connections.spawn(async move {
            let _slot = slot;
            let _close = close;
            let accepted = acceptor.accept(stream).await;
            // The one that gave way is closed.
            let kept = handshake.swap(false, Ordering::SeqCst);
            if let (Ok(stream), true) = (accepted, kept) {
                let (issued, mut access) = watch::channel(None::<Arc<Authority>>);
                let issued = Arc::new(issued);
                let service = hyper::service::service_fn(
                    move |mut request: http::Request<hyper::body::Incoming>| {
                        request.extensions_mut().insert(connection);
                        request.extensions_mut().insert(ConnectInfo(peer));
                        let response = router.clone().oneshot(request.map(axum::body::Body::new));
                        let issued = issued.clone();
                        async move {
                            let response = response.await?;
                            if let Some(TokenIssued(authority)) = response.extensions().get() {
                                issued.send_replace(Some(authority.clone()));
                            }
                            Ok::<_, Infallible>(response)
                        }
                    },
                );
                let connection = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                // Security Protocol S5: a key replacement ends the authority of the token, and so
                // this connection.
                let ended = async {
                    let issued = access.wait_for(Option::is_some).await;
                    let authority = issued.ok().and_then(|issued| issued.clone());
                    match authority {
                        Some(authority) => authority.expire().await,
                        None => pending().await,
                    }
                };
                tokio::select! {
                    _ = connection => {}
                    () = ended => {}
                }
            }
        });
        unfinished.push_back((waits, task));
    }
    drop(listener);
    connections.shutdown().await;
}

struct CloseConnection<F: Fn(ConnectionId)> {
    connection: ConnectionId,
    closed: Arc<F>,
}

impl<F: Fn(ConnectionId)> Drop for CloseConnection<F> {
    fn drop(&mut self) {
        (self.closed)(self.connection);
    }
}

/// Descriptors one held connection may need at once: its socket, and while its one HTTP/1.1
/// request is forwarded, envd's opened socket entry and the connection to it (`gateway::send`).
const DESCRIPTORS_PER_CONNECTION: usize = 3;

/// Security Protocol S5: the connections this process's own descriptor limit leaves room
/// for beside the descriptors held when serving began, each with every descriptor its
/// request needs.
fn connection_budget(limit: usize, at_serve: usize) -> usize {
    limit.saturating_sub(at_serve) / DESCRIPTORS_PER_CONNECTION
}

/// The budget of this process when it begins to serve.
fn own_budget() -> usize {
    connection_budget(descriptor_limit(), open_descriptors())
}

/// The soft descriptor limit (RLIMIT_NOFILE) of this process, as the kernel reports it;
/// unlimited if unknown.
fn descriptor_limit() -> usize {
    std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|limits| soft_descriptor_limit(&limits))
        .unwrap_or(usize::MAX)
}

/// The soft value of the "Max open files" row of `/proc/<pid>/limits`.
fn soft_descriptor_limit(limits: &str) -> Option<usize> {
    let row = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?;
    match row.split_whitespace().next()? {
        "unlimited" => Some(usize::MAX),
        soft => soft.parse().ok(),
    }
}

/// The descriptors this process holds now; 0 if unknown.
fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

/// One held connection, from accept until it closes, provisional or authorized.
struct Held(Arc<AtomicUsize>);

impl Held {
    /// A slot within `budget`, or `None` without room.
    fn admit(held: &Arc<AtomicUsize>, budget: usize) -> Option<Self> {
        held.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            n.checked_add(1).filter(|total| *total <= budget)
        })
        .ok()
        .map(|_| Self(held.clone()))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security Protocol S5: each held connection keeps room for every descriptor its
    /// request needs, within this process's own limit.
    #[test]
    fn the_budget_leaves_each_connection_its_request_descriptors() {
        assert_eq!(connection_budget(256, 16), 80);
        assert_eq!(connection_budget(256, 255), 0);
        assert_eq!(connection_budget(16, 256), 0);
        for at_serve in [0, 16, 100, 255] {
            assert!(
                at_serve + DESCRIPTORS_PER_CONNECTION * connection_budget(256, at_serve) <= 256
            );
        }
        let limits = "Max cpu time  unlimited  unlimited  seconds\n\
                      Max open files            1024                 524288               files\n";
        assert_eq!(soft_descriptor_limit(limits), Some(1024));
        assert_eq!(
            soft_descriptor_limit("Max open files  unlimited  unlimited  files\n"),
            Some(usize::MAX)
        );
        assert_eq!(soft_descriptor_limit("Max processes  10  10\n"), None);
        assert!(open_descriptors() > 0);
        assert!(descriptor_limit() >= open_descriptors());
    }

    /// Security Protocol S5: a client that sends nothing, or stops after part of its ClientHello,
    /// stays until a newcomer needs its place; the oldest goes first and its identity is released.
    /// A connection that finished its handshake never gives way.
    #[tokio::test]
    async fn at_a_full_table_the_oldest_unfinished_handshake_gives_way() {
        use rustls::{pki_types::PrivateKeyDer, server::ResolvesServerCertUsingSni, sign};
        use tee_seller::client_key::{proving, Known};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let key = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
        let mut names = ResolvesServerCertUsingSni::new();
        let certified = sign::CertifiedKey::new(vec![der.clone()], key);
        names.add("localhost", certified).unwrap();
        let customer = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let public = customer.verifying_key().to_bytes();
        let clients = Arc::new(Known(move |key: &[u8; 32]| *key == public));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (closed, mut released) = tokio::sync::mpsc::unbounded_channel();
        let router = axum::Router::new().route("/", axum::routing::get(|| async { "served" }));
        tokio::spawn(serve_until(
            listener,
            Transport::new(Arc::new(names), clients).unwrap(),
            router,
            move |connection: ConnectionId| closed.send(connection.0).unwrap(),
            pending(),
            2,
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots);
        let config = proving(config, &customer);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        // An answered request proves that the server finished the handshake too.
        let served = || async {
            let stream = TcpStream::connect(address).await.unwrap();
            let name = "localhost".try_into().unwrap();
            let mut stream = connector.connect(name, stream).await.ok()?;
            get(&mut stream).await.then_some(stream)
        };
        async fn get(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin)) -> bool {
            let request = b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n";
            let mut buffer = [0; 256];
            stream.write_all(request).await.is_ok()
                && matches!(stream.read(&mut buffer).await,
                    Ok(length) if buffer[..length].starts_with(b"HTTP/1.1 200"))
        }
        let mut silent = TcpStream::connect(address).await.unwrap();
        let mut partial = TcpStream::connect(address).await.unwrap();
        // The first bytes of a TLS record of 256 bytes.
        partial.write_all(&[22, 3, 1, 1, 0, 1]).await.unwrap();
        let mut buffer = [0; 256];

        let mut first = served().await.unwrap();
        assert_eq!(released.recv().await, Some(0));
        assert!(matches!(silent.read(&mut buffer).await, Ok(0) | Err(_)));
        let second = served().await.unwrap();
        assert_eq!(released.recv().await, Some(1));
        assert!(matches!(partial.read(&mut buffer).await, Ok(0) | Err(_)));

        assert!(served().await.is_none(), "both places are in use");
        assert!(get(&mut first).await);
        assert!(released.try_recv().is_err());
        drop(second);
        assert_eq!(released.recv().await, Some(3));
    }
}
