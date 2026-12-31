//! The daughter's TLS 1.3 listener: one connection identity per TLS connection, kept
//! across requests on it and released when it ends (Interfaces §4.3 "bound to the
//! checked TLS connection"), with its peer address.

use axum::{
    extract::{ConnectInfo, Request},
    routing::get,
    Extension, Router,
};
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Empty};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sandbox_supervisor::{
    authority::Authority,
    gateway::{ConnectionId, TokenIssued},
    serve::{listen, serve, Transport},
};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tee_seller::client_key::{proving, Known};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

fn customer() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

/// Interfaces §4: the clients of these listeners, of which each has the same known key.
fn known() -> Arc<Known<impl Fn(&[u8; 32]) -> bool>> {
    let customer = customer().verifying_key().to_bytes();
    Arc::new(Known(move |key: &[u8; 32]| *key == customer))
}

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

/// Security Protocol S5: a connection with access keeps its place while it is idle. If its peer is
/// gone without a close, only the kernel's keep-alive ends it, on every connection of the endpoint.
#[tokio::test]
async fn the_kernel_checks_each_accepted_connection_for_its_peer() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = listen(address.parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let _client = TcpStream::connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let checked = rustix::net::sockopt::socket_keepalive(&accepted).unwrap();
        assert!(checked, "{address}");
    }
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
        Transport::new(certificates.clone(), known()).unwrap(),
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
    .with_root_certificates(roots);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(proving(config, &customer())));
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
        Transport::new(certificates, known()).unwrap(),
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
    .with_root_certificates(roots);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(proving(config, &customer())));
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
    let transport = Transport::new(current_key.clone(), known()).unwrap();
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
    .with_root_certificates(roots);
    let connector = tokio_rustls::TlsConnector::from(Arc::new(proving(config, &customer())));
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

type Client = tokio_rustls::client::TlsStream<TcpStream>;

/// One test at a time lowers the descriptor limit and fills the table of connections.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The listener over three routes, each answered `answered`: `/token` also gives its connection an
/// access token under `access`, and `/wait` waits for `release`.
struct Served {
    address: SocketAddr,
    clients: rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>,
    customer: tokio_rustls::TlsConnector,
    /// The identities of the closed connections: the first accepted one has 0.
    closed: Arc<Mutex<Vec<u64>>>,
    /// The requests to `/wait` that arrived.
    waiting: Arc<AtomicUsize>,
    release: Arc<Notify>,
    access: Arc<Authority>,
}

impl Served {
    async fn new() -> Self {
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
        let closed = Arc::new(Mutex::new(Vec::new()));
        let waiting = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let (seen, arrived, released) = (closed.clone(), waiting.clone(), release.clone());
        let wait = || async move {
            arrived.fetch_add(1, Ordering::SeqCst);
            released.notified().await;
            "answered"
        };
        let access = Authority::new(u64::MAX, 0, tokio::time::Instant::now());
        let token = Extension(TokenIssued(access.clone()));
        let router = Router::new()
            .route("/public", get(|| async { "answered" }))
            .route("/token", get(|| async move { (token, "answered") }))
            .route("/wait", get(wait));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            Transport::new(certificates, known()).unwrap(),
            router,
            move |c: ConnectionId| seen.lock().unwrap().push(c.0),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let clients = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
        Self {
            address,
            customer: Arc::new(proving(clients.clone(), &customer())).into(),
            clients,
            closed,
            waiting,
            release,
            access,
        }
    }

    /// The listener in a process with few descriptors.
    async fn small() -> (Self, tokio::sync::MutexGuard<'static, ()>) {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        let alone = ALONE.lock().await;
        let maximum = getrlimit(Resource::Nofile).maximum;
        let current = Some(512);
        setrlimit(Resource::Nofile, Rlimit { current, maximum }).unwrap();
        (Self::new().await, alone)
    }

    /// The clients without a key and with an unknown one.
    fn strangers(&self) -> [tokio_rustls::TlsConnector; 2] {
        let unknown = SigningKey::from_bytes(&[2; 32]);
        [
            self.clients.clone().with_no_client_auth(),
            proving(self.clients.clone(), &unknown),
        ]
        .map(|config| Arc::new(config).into())
    }

    fn closed(&self) -> Vec<u64> {
        self.closed.lock().unwrap().clone()
    }

    /// Once `requests` requests to `/wait` arrived.
    async fn arrived(&self, requests: usize) {
        while self.waiting.load(Ordering::SeqCst) < requests {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// A new connection of `client`, or an error if the listener closed it in the handshake. The
    /// client ends its part of the handshake before the listener knows its key.
    async fn greet(&self, client: &tokio_rustls::TlsConnector) -> std::io::Result<Client> {
        let tcp = TcpStream::connect(self.address).await?;
        client.connect("localhost".try_into().unwrap(), tcp).await
    }

    /// A new connection of the customer.
    async fn connect(&self) -> std::io::Result<Client> {
        self.greet(&self.customer).await
    }

    /// A new connection of the customer that `request` is answered on.
    async fn asks(&self, request: &str) -> Client {
        let client = self.connect().await;
        let mut client = client.expect("a new connection was refused");
        assert!(answered(&mut client, request, 1).await);
        client
    }
}

/// Sends `bytes` and reads until `answers` answers came or the connection ended.
async fn answered(client: &mut Client, bytes: &str, answers: usize) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if client.write_all(bytes.as_bytes()).await.is_err() || client.flush().await.is_err() {
        return false;
    }
    let (mut read, mut buffer) = (String::new(), [0; 1024]);
    while read.matches("answered").count() < answers {
        match client.read(&mut buffer).await {
            Ok(length) if length > 0 => read += std::str::from_utf8(&buffer[..length]).unwrap(),
            _ => return false,
        }
    }
    true
}

const PUBLIC: &str = "GET /public HTTP/1.1\r\nhost: localhost\r\n\r\n";
const TOKEN: &str = "GET /token HTTP/1.1\r\nhost: localhost\r\n\r\n";

/// Interfaces §4: a client that proves no key or an unknown one gets no connection, so no answer,
/// not even a refusal. A known one completes a full handshake on each connection.
#[tokio::test]
async fn a_client_without_a_known_key_gets_no_answer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let served = Served::new().await;
    for stranger in served.strangers() {
        let mut client = served.greet(&stranger).await.unwrap();
        let _ = client.write_all(PUBLIC.as_bytes()).await;
        let read = client.read(&mut [0; 1]).await;
        assert!(!matches!(read, Ok(length) if length > 0), "an answer");
    }
    assert_eq!(served.closed(), [0, 1]);
    for _ in 0..2 {
        let client = served.asks(PUBLIC).await;
        let kind = client.get_ref().1.handshake_kind();
        assert_eq!(kind, Some(rustls::HandshakeKind::Full));
    }
}

/// A client key that signs its first handshake and gives the signature of it in each later one.
#[derive(Debug)]
struct Taken {
    key: Arc<dyn rustls::sign::SigningKey>,
    signature: Arc<Mutex<Option<Vec<u8>>>>,
}

#[derive(Debug)]
struct TakenSigner(Box<dyn rustls::sign::Signer>, Arc<Mutex<Option<Vec<u8>>>>);

impl rustls::sign::SigningKey for Taken {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        let signer = self.key.choose_scheme(offered)?;
        Some(Box::new(TakenSigner(signer, self.signature.clone())))
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.key.algorithm()
    }
}

impl rustls::sign::Signer for TakenSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut taken = self.1.lock().unwrap();
        if taken.is_none() {
            *taken = Some(self.0.sign(message)?);
        }
        Ok(taken.clone().unwrap())
    }
    fn scheme(&self) -> rustls::SignatureScheme {
        self.0.scheme()
    }
}

/// Interfaces §4: "the key is public and the signature covers only this handshake": what a server
/// that the customer greeted first holds of it opens no connection to the daughter, and none to
/// that server itself again.
#[tokio::test]
async fn a_signature_of_another_handshake_proves_no_key() {
    let (first, daughter) = (Served::new().await, Served::new().await);
    let signature = Arc::new(Mutex::new(None));
    let taking = |served: &Served| -> tokio_rustls::TlsConnector {
        let made = tee_seller::client_key::certificate(&customer());
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
        let key = rustls::crypto::ring::sign::any_supported_type(&der.into()).unwrap();
        let signature = signature.clone();
        let key = CertifiedKey::new(
            vec![made.cert.der().clone()],
            Arc::new(Taken { key, signature }),
        );
        let key = rustls::sign::SingleCertAndKey::from(key);
        let clients = served.clients.clone();
        Arc::new(clients.with_client_cert_resolver(Arc::new(key))).into()
    };
    let mut own = first.greet(&taking(&first)).await.unwrap();
    assert!(answered(&mut own, PUBLIC, 1).await);
    assert!(signature.lock().unwrap().is_some());
    for served in [&daughter, &first] {
        let mut client = served.greet(&taking(served)).await.unwrap();
        assert!(!answered(&mut client, PUBLIC, 1).await);
    }
    daughter.asks(PUBLIC).await;
}

const WAIT: &str = "GET /wait HTTP/1.1\r\nhost: localhost\r\n\r\n";

/// Security Protocol S5: strangers never finish their handshake, and at a full table the oldest such
/// connection gives way. Neither silent ones nor a flood of refused ones ends a connection of the
/// customer or keeps a new one out.
#[tokio::test]
async fn strangers_never_shut_a_known_client_out() {
    let (served, _alone) = Served::small().await;
    let mut customers = vec![served.asks(PUBLIC).await];
    let mut silent = VecDeque::new();
    while served.closed().is_empty() {
        silent.push_back(TcpStream::connect(served.address).await.unwrap());
    }
    assert_eq!(served.closed()[0], 1, "not the oldest handshake");
    customers.push(served.asks(PUBLIC).await);
    let strangers = served.strangers();
    for _ in 0..silent.len() {
        for stranger in &strangers {
            let _ = served.greet(stranger).await;
        }
        silent.push_back(TcpStream::connect(served.address).await.unwrap());
        silent.pop_front();
    }
    customers.push(served.asks(PUBLIC).await);
    for customer in &mut customers {
        assert!(answered(customer, PUBLIC, 1).await);
    }
}

/// Security Protocol S5 "exhausted pool": with a request in progress on every connection a new one
/// is refused, and none is closed for it. It gets in once one is answered.
#[tokio::test]
async fn requests_in_progress_are_never_cut_for_a_new_connection() {
    use tokio::io::AsyncReadExt;
    let (served, _alone) = Served::small().await;
    let mut busy = Vec::new();
    loop {
        let Ok(mut client) = served.connect().await else {
            break;
        };
        let _ = answered(&mut client, WAIT, 0).await;
        let mut end = [0; 1];
        tokio::select! {
            _ = client.read(&mut end) => break,
            () = served.arrived(busy.len() + 1) => busy.push(client),
        }
    }
    assert!(!busy.is_empty());
    assert!(served.closed().is_empty(), "a request was cut");
    served.release.notify_one();
    assert!(answered(&mut busy[0], "", 1).await);
    drop(busy.remove(0));
    while served.closed().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let _customer = served.asks(PUBLIC).await;
    assert_eq!(served.closed(), [0]);
}

/// Security Protocol S5: idle connections with an access token on every place keep them, as no time
/// ends one, and a new one gets in once one of them closed.
#[tokio::test]
async fn connections_with_access_are_never_closed_for_a_new_connection() {
    let (served, _alone) = Served::small().await;
    let mut held = Vec::new();
    loop {
        let Ok(mut client) = served.connect().await else {
            break;
        };
        if !answered(&mut client, TOKEN, 1).await {
            break;
        }
        held.push(client);
        assert!(
            served.closed().is_empty(),
            "a connection with access was cut"
        );
    }
    assert!(served.closed().is_empty());
    for client in &mut held {
        assert!(answered(client, PUBLIC, 1).await);
    }
    drop(held.remove(0));
    while served.closed().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let _customer = served.asks(PUBLIC).await;
    assert_eq!(served.closed(), [0]);
}

/// Security Protocol S5: a key replacement invalidates "old connections, tokens and challenges". The
/// connections with the old access close, idle or with a request in progress, so none of them holds
/// a place any more. One without access stays.
#[tokio::test]
async fn a_key_replacement_closes_the_connections_with_the_old_access() {
    let served = Served::new().await;
    let _idle = served.asks(TOKEN).await;
    let mut busy = served.asks(TOKEN).await;
    assert!(answered(&mut busy, WAIT, 0).await);
    served.arrived(1).await;
    let mut public = served.asks(PUBLIC).await;
    assert!(served.closed().is_empty());
    served.access.renew();
    let both = async {
        while served.closed().len() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    let bound = std::time::Duration::from_secs(5);
    let ended = tokio::time::timeout(bound, both).await;
    assert!(ended.is_ok(), "open: {:?} closed", served.closed());
    let mut closed = served.closed();
    closed.sort_unstable();
    assert_eq!(closed, [0, 1]);
    assert!(answered(&mut public, PUBLIC, 1).await);
}
