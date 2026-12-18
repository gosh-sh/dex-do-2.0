//! The daughter's attested TLS service on port 8700 (GOSH Sandbox §3; Interfaces §4).
//!
//! TLS 1.3 only, with the key whose SPKI digest Boot binds, under the IP certificate
//! that `certificates` currently resolves, so a renewal reaches new connections
//! (T §8.1, §22.1 live IP certificate check). Every TLS connection gets
//! one fresh [`ConnectionId`], kept by all requests on it, so a challenge, a live
//! appraisal and an access token stay bound to the actual connection that proved them
//! (Interfaces §4.3); `closed` releases them when the connection ends. Each request also
//! carries the connection's peer address as [`ConnectInfo`].
//!
//! A transport replacement (Extensions X12) generates a new key inside this daughter and
//! [`Transport::switch`]es to it: each connection completes its handshake with the key and
//! certificate current when it was accepted, so exactly the connections from the answered
//! identity on prove possession of the candidate key.

use crate::{gateway::ConnectionId, lease::Lease};
use axum::{extract::ConnectInfo, serve::Listener};
use rustls::server::ResolvesServerCert;
use std::{
    future::{pending, Future},
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::task::JoinSet;
use tower::ServiceExt;

/// T §17 "TLS handshake | 10 s", reused by Security Protocol S5: a connection whose handshake
/// is not complete within it is closed.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS configuration new connections get, and the identity of the next connection.
pub struct Transport {
    state: Mutex<(Arc<rustls::ServerConfig>, u64)>,
}

impl Transport {
    pub fn new(certificates: Arc<dyn ResolvesServerCert>) -> Result<Arc<Self>, String> {
        Ok(Arc::new(Self {
            state: Mutex::new((config(certificates)?, 0)),
        }))
    }

    /// Serves every connection accepted from now on with `certificates`; answers the first
    /// of them. Every connection from that identity on, and none before it, completes its
    /// handshake with them.
    pub fn switch(
        &self,
        certificates: Arc<dyn ResolvesServerCert>,
    ) -> Result<ConnectionId, String> {
        let config = config(certificates)?;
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

fn config(certificates: Arc<dyn ResolvesServerCert>) -> Result<Arc<rustls::ServerConfig>, String> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "cannot configure TLS")?
    .with_no_client_auth()
    .with_cert_resolver(certificates);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No resumption: every connection completes a full handshake with the bound key.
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
    serve_until(listener, transport, router, closed, pending()).await;
    Ok(())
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
) {
    let closed = Arc::new(closed);
    let budget = connection_budget(descriptor_limit(), open_descriptors());
    let held = Arc::new(AtomicUsize::new(0));
    let mut connections = JoinSet::new();
    tokio::pin!(stop);
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            () = &mut stop => break,
            _ = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        let Some(slot) = Held::admit(&held, budget) else {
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
            _slot: slot,
        };
        connections.spawn(async move {
            let _close = close;
            if let Ok(Ok(stream)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            {
                let service = hyper::service::service_fn(
                    move |mut request: http::Request<hyper::body::Incoming>| {
                        request.extensions_mut().insert(connection);
                        request.extensions_mut().insert(ConnectInfo(peer));
                        router.clone().oneshot(request.map(axum::body::Body::new))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });
    }
    drop(listener);
    connections.shutdown().await;
}

struct CloseConnection<F: Fn(ConnectionId)> {
    connection: ConnectionId,
    closed: Arc<F>,
    _slot: Held,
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

    /// Security Protocol S5: above the budget a new connection is refused, a held one,
    /// already authorized or not, keeps its slot, and a slot returns only at close.
    #[test]
    fn a_new_connection_never_takes_a_held_slot() {
        let held = Arc::new(AtomicUsize::new(0));
        let first = Held::admit(&held, 2).expect("room");
        let second = Held::admit(&held, 2).expect("room");
        assert!(Held::admit(&held, 2).is_none());
        assert!(Held::admit(&held, 2).is_none());
        assert_eq!(held.load(Ordering::SeqCst), 2);
        drop(first);
        let third = Held::admit(&held, 2).expect("room after close");
        assert!(Held::admit(&held, 2).is_none());
        drop((second, third));
        assert_eq!(held.load(Ordering::SeqCst), 0);
        assert!(Held::admit(&held, 0).is_none());
    }
}
