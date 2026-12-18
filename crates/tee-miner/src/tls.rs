//! Process-owned HTTPS identity and atomic, validated certificate installation.

use crate::key_mark::Handoff;
use hyper::{
    body::{Body, Frame, Incoming, SizeHint},
    service::Service as _,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use rand_core::{OsRng, RngCore};
use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{ClientHello, ResolvesServerCert},
    sign::{CertifiedKey, Signer, SigningKey as TlsSigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{watch, Notify},
    task::JoinSet,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use zeroize::Zeroizing;

pub fn generate_signing_key() -> Arc<SigningKey> {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        if let Ok(key) = SigningKey::from_slice(bytes.as_ref()) {
            return Arc::new(key);
        }
    }
}

/// The secret of a P-256 key, for the sealed state (section 6.1).
pub(crate) fn secret(key: &SigningKey) -> Zeroizing<[u8; 32]> {
    let mut bytes = key.to_bytes();
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(&bytes);
    zeroize::Zeroize::zeroize(&mut bytes[..]);
    secret
}

pub struct TlsIdentity {
    key: Arc<SigningKey>,
    public: Vec<u8>,
    spki: Vec<u8>,
    /// Set when a greater `critical_at` retires the keys of this generation
    /// (section 6.1).
    pub(crate) retired: Arc<RwLock<bool>>,
}

impl fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsIdentity")
    }
}

impl TlsIdentity {
    pub fn new() -> Result<Arc<Self>, String> {
        Self::from_key(generate_signing_key())
    }

    /// The identity of a sealed key (section 6.1).
    pub(crate) fn from_secret(secret: &[u8; 32]) -> Result<Arc<Self>, String> {
        let key = SigningKey::from_slice(secret).map_err(|_| "invalid TLS key")?;
        Self::from_key(Arc::new(key))
    }

    pub(crate) fn secret(&self) -> Zeroizing<[u8; 32]> {
        secret(&self.key)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(secret: [u8; 32]) -> Result<Arc<Self>, String> {
        Self::from_secret(&Zeroizing::new(secret))
    }

    /// The private TLS key, for the tests that search responses for it.
    #[cfg(test)]
    pub(crate) fn private_bytes_for_test(&self) -> Vec<u8> {
        self.key.to_bytes().to_vec()
    }

    fn from_key(key: Arc<SigningKey>) -> Result<Arc<Self>, String> {
        let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let remote = rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
            key: key.clone(),
            public: public.clone(),
        }))
        .map_err(|_| "cannot construct TLS identity")?;
        Ok(Arc::new(Self {
            key,
            public,
            spki: remote.public_key_der(),
            retired: Arc::default(),
        }))
    }

    pub fn spki_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.spki).into()
    }

    /// This key as a certificate signer for the test CA of test builds.
    #[cfg(feature = "test-certificates")]
    pub(crate) fn key_pair(&self) -> Result<rcgen::KeyPair, String> {
        rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
            key: self.key.clone(),
            public: self.public.clone(),
        }))
        .map_err(|_| "cannot construct TLS certificate".to_owned())
    }

    pub(crate) fn csr_der(&self, ip: IpAddr) -> Result<Vec<u8>, String> {
        let remote = rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
            key: self.key.clone(),
            public: self.public.clone(),
        }))
        .map_err(|_| "cannot construct TLS CSR")?;
        let mut params =
            rcgen::CertificateParams::new(vec![ip.to_string()]).map_err(|_| "invalid CSR IP")?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params
            .serialize_request(&remote)
            .map(|csr| csr.der().to_vec())
            .map_err(|_| "cannot sign TLS CSR".to_owned())
    }

    /// A self-signed certificate for this key. Its client pins the attested
    /// `tls_spki_sha256` instead of a CA (technical section 22.5).
    pub(crate) fn self_signed(self: &Arc<Self>) -> Result<Arc<CertifiedKey>, String> {
        let remote = rcgen::KeyPair::from_remote(Box::new(RemoteSigner {
            key: self.key.clone(),
            public: self.public.clone(),
        }))
        .map_err(|_| "cannot construct TLS certificate")?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|_| "cannot construct TLS certificate")?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params
            .self_signed(&remote)
            .map_err(|_| "cannot sign TLS certificate")?;
        Ok(Arc::new(CertifiedKey::new(
            vec![certificate.der().clone()],
            Arc::new(ServerSigner {
                identity: self.clone(),
            }),
        )))
    }
}

struct RemoteSigner {
    key: Arc<SigningKey>,
    public: Vec<u8>,
}
impl rcgen::RemoteKeyPair for RemoteSigner {
    fn public_key(&self) -> &[u8] {
        &self.public
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature: Signature = self.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

#[derive(Clone)]
struct ServerSigner {
    identity: Arc<TlsIdentity>,
}
impl fmt::Debug for ServerSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerSigner")
    }
}
impl TlsSigningKey for ServerSigner {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.identity.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}
impl Signer for ServerSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        // Section 8.1: a retired generation's TLS key serves no new session.
        let retired = &self.identity.retired;
        if *retired.read().unwrap_or_else(|e| e.into_inner()) {
            return Err(rustls::Error::General("retired TLS key".to_owned()));
        }
        let signature: Signature = self.identity.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// The roots that verify the miner's IP certificate (technical section 8.1);
/// the deployment module verifies miner certificates with the same roots.
#[cfg(not(feature = "test-certificates"))]
pub fn miner_certificate_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// Test builds trust only the committed test CA (technical section 8.1, "Test
/// builds").
#[cfg(feature = "test-certificates")]
pub fn miner_certificate_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates([CertificateDer::from(crate::test_ca::CERTIFICATE)]);
    roots
}

#[derive(Clone, Copy, Debug)]
pub struct CertificateValidity {
    pub not_before: u64,
    pub not_after: u64,
}
struct Installed {
    key: Arc<CertifiedKey>,
    validity: CertificateValidity,
}

pub struct CertificateState {
    identity: Arc<TlsIdentity>,
    roots: Arc<rustls::RootCertStore>,
    active: RwLock<Option<Installed>>,
    ready: watch::Sender<bool>,
    #[cfg(test)]
    test_now: Option<Arc<std::sync::atomic::AtomicU64>>,
}
impl fmt::Debug for CertificateState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertificateState")
    }
}

impl CertificateState {
    pub fn new(identity: Arc<TlsIdentity>) -> Self {
        Self::with_roots(identity, miner_certificate_roots())
    }

    fn with_roots(identity: Arc<TlsIdentity>, roots: rustls::RootCertStore) -> Self {
        let (ready, _) = watch::channel(false);
        Self {
            identity,
            roots: Arc::new(roots),
            active: RwLock::new(None),
            ready,
            #[cfg(test)]
            test_now: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        identity: Arc<TlsIdentity>,
        roots: Vec<Vec<u8>>,
        now: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        let mut store = rustls::RootCertStore::empty();
        store.add_parsable_certificates(roots.into_iter().map(CertificateDer::from));
        let mut state = Self::with_roots(identity, store);
        state.test_now = Some(now);
        state
    }

    pub(crate) fn now_seconds(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = &self.test_now {
            return now.load(std::sync::atomic::Ordering::SeqCst);
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn install(&self, chain: Vec<Vec<u8>>, ip: IpAddr) -> Result<CertificateValidity, String> {
        if chain.is_empty() || chain.len() > 8 || chain.iter().any(|der| der.len() > 128 * 1024) {
            return Err("invalid certificate chain bounds".to_owned());
        }
        let now = self.now_seconds();
        let (remaining, leaf) =
            parse_x509_certificate(&chain[0]).map_err(|_| "invalid certificate DER")?;
        if !remaining.is_empty() {
            return Err("invalid certificate DER".to_owned());
        }
        if !leaf
            .extended_key_usage()
            .map_err(|_| "invalid certificate usage")?
            .is_some_and(|usage| usage.value.server_auth)
        {
            return Err("certificate is not for server authentication".to_owned());
        }
        let validity = CertificateValidity {
            not_before: leaf
                .validity()
                .not_before
                .timestamp()
                .try_into()
                .map_err(|_| "invalid certificate interval")?,
            not_after: leaf
                .validity()
                .not_after
                .timestamp()
                .try_into()
                .map_err(|_| "invalid certificate interval")?,
        };
        if validity.not_before > now
            || now >= validity.not_after
            || validity.not_before >= validity.not_after
        {
            return Err("certificate not currently valid".to_owned());
        }
        let san = leaf
            .subject_alternative_name()
            .map_err(|_| "invalid certificate SAN")?
            .ok_or("missing IP SAN")?;
        let expected = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        if !san.value.general_names.iter().any(
            |name| matches!(name, GeneralName::IPAddress(bytes) if *bytes == expected.as_slice()),
        ) {
            return Err("certificate IP mismatch".to_owned());
        }
        if <[u8; 32]>::from(Sha256::digest(leaf.public_key().raw)) != self.identity.spki_sha256() {
            return Err("certificate key mismatch".to_owned());
        }
        let chain: Vec<_> = chain.into_iter().map(CertificateDer::from).collect();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            self.roots.clone(),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| "invalid certificate roots")?;
        verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::IpAddress(ip.into()),
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(now)),
            )
            .map_err(|_| "certificate chain verification failed")?;
        let key = Arc::new(CertifiedKey::new(
            chain,
            Arc::new(ServerSigner {
                identity: self.identity.clone(),
            }),
        ));
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = Some(Installed { key, validity });
        self.ready.send_replace(true);
        Ok(validity)
    }

    /// The end of the installed certificate's validity while it is valid now.
    pub(crate) fn valid_until(&self) -> Option<u64> {
        let now = self.now_seconds();
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|installed| {
                installed.validity.not_before <= now && now < installed.validity.not_after
            })
            .map(|installed| installed.validity.not_after)
    }

    pub(crate) fn current(&self) -> Option<Arc<CertifiedKey>> {
        let now = self.now_seconds();
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|installed| {
                installed.validity.not_before <= now && now < installed.validity.not_after
            })
            .map(|installed| installed.key.clone())
    }

    pub(crate) async fn wait_ready(&self) -> Result<(), String> {
        let mut ready = self.ready.subscribe();
        ready
            .wait_for(|value| *value)
            .await
            .map_err(|_| "certificate state stopped".to_owned())?;
        Ok(())
    }
}
impl ResolvesServerCert for CertificateState {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}

/// How long a peer may take to send a request head; after the head, the
/// request body; and, once the handler has returned its response, to receive
/// that response. A connection late in any of these phases is closed: a late
/// request without a response, a late response cut off. The handler's own
/// processing time is not bounded. These bounds apply only to the servers in
/// this module: the operator API on port 8700 of the miner and of the
/// deployment module, and the miner's HTTP-01 listener on TCP 80. Seller-tool
/// sockets, which carry `/v1/infer`, are served by `axum::serve` in `runtime`
/// and have none of these bounds.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) async fn serve<L: axum::serve::Listener>(
    listener: L,
    router: axum::Router,
    certificates: Arc<dyn ResolvesServerCert>,
    stop: watch::Receiver<bool>,
) -> Result<(), String> {
    serve_with(listener, router, Some(certificates), stop, TRANSFER_TIMEOUT).await
}

/// Serves the public HTTP-01 listener in plain HTTP with the accept loop and
/// connection bounds of `serve`.
pub async fn serve_http<L: axum::serve::Listener>(
    listener: L,
    router: axum::Router,
    stop: watch::Receiver<bool>,
) -> Result<(), String> {
    serve_with(listener, router, None, stop, TRANSFER_TIMEOUT).await
}

/// Serves `router` until `stop`: over TLS 1.3 with `certificates`, otherwise
/// in plain HTTP. Like `axum::serve`, the listener's `accept` skips an error of
/// one pending connection and retries any other error, such as descriptor
/// exhaustion, after one second, so a failed `accept` never stops the server.
pub(crate) async fn serve_with<L: axum::serve::Listener>(
    mut listener: L,
    router: axum::Router,
    certificates: Option<Arc<dyn ResolvesServerCert>>,
    mut stop: watch::Receiver<bool>,
    timeout: Duration,
) -> Result<(), String> {
    let acceptor = certificates.map(tls_acceptor).transpose()?;
    let mut connections = JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            changed = stop.changed() => { if changed.is_err() || *stop.borrow() { break; } }
            (stream, _) = listener.accept() => {
                let acceptor = acceptor.clone();
                let router = router.clone();
                connections.spawn(async move {
                    match acceptor {
                        Some(acceptor) => {
                            if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                                serve_connection(stream, router, timeout).await;
                            }
                        }
                        None => serve_connection(stream, router, timeout).await,
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

fn tls_acceptor(
    certificates: Arc<dyn ResolvesServerCert>,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "cannot configure operator TLS")?
    .with_no_client_auth()
    .with_cert_resolver(certificates);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Serves one HTTP/1.1 request and closes the connection, so pipelined
/// requests are never answered. hyper closes the connection when the request
/// head does not arrive within `timeout`; it is also closed, without a
/// response, when the request body does not arrive within `timeout` of its
/// head, and when the response is not written within `timeout` of the moment
/// the handler returns it. The exit of a finished handoff is notified once its
/// answer is written (section 6.2).
pub(crate) async fn serve_connection<S>(stream: S, router: axum::Router, timeout: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let expired = Arc::new(Notify::new());
    let late = expired.clone();
    let answered = Arc::new(Notify::new());
    let answer = answered.clone();
    let exit = Arc::new(std::sync::Mutex::new(None));
    let exits = exit.clone();
    let router = hyper_util::service::TowerToHyperService::new(router);
    let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        let response = router.call(request.map(|body| BoundedBody {
            body,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            expired: late.clone(),
        }));
        let (answer, exits) = (answer.clone(), exits.clone());
        Handoff::new(async move {
            let mut response = response.await;
            if let Ok(response) = &mut response {
                let handoff = response.extensions_mut().remove::<crate::handoff::Exit>();
                *exits.lock().unwrap_or_else(|e| e.into_inner()) = handoff;
            }
            answer.notify_one();
            response
        })
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(timeout)
        .keep_alive(false)
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
    tokio::select! {
        written = connection => {
            let handoff = exit.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let (Ok(()), Some(crate::handoff::Exit(exit))) = (written, handoff) {
                exit.notify_one();
            }
        }
        _ = expired.notified() => {}
        _ = async { answered.notified().await; tokio::time::sleep(timeout).await } => {}
    }
}

/// A request body that must arrive before `deadline`. While it is late, it
/// notifies `expired`; a finished or dropped body leaves the handler's
/// processing unbounded.
struct BoundedBody {
    body: Incoming,
    deadline: Pin<Box<tokio::time::Sleep>>,
    expired: Arc<Notify>,
}

impl Body for BoundedBody {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = &mut *self;
        let frame = Pin::new(&mut this.body).poll_frame(context);
        if frame.is_pending() && this.deadline.as_mut().poll(context).is_ready() {
            this.expired.notify_one();
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
