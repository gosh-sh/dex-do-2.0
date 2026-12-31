//! Process-owned HTTPS identity and its self-signed certificate (technical section 8.1).

use crate::key_mark::Handoff;
use hyper::{body::Incoming, service::Service as _};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use rand_core::{OsRng, RngCore};
use rustls::{
    pki_types::SubjectPublicKeyInfoDer,
    server::ResolvesServerCert,
    sign::{CertifiedKey, Signer, SigningKey as TlsSigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    task::JoinSet,
};
use zeroize::Zeroizing;

fn generate_signing_key() -> Arc<SigningKey> {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(bytes.as_mut());
        if let Ok(key) = SigningKey::from_slice(bytes.as_ref()) {
            return Arc::new(key);
        }
    }
}

pub struct TlsIdentity {
    key: Arc<SigningKey>,
    public: Vec<u8>,
    spki: Vec<u8>,
    /// Section 6.1: critical rotation retires the whole generation.
    pub(crate) retired: Arc<RwLock<bool>>,
    /// Section 6.2: after takeover only the established connection can
    /// carry the final answer. The generation still has to finish erasing.
    transferred: RwLock<bool>,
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

    /// The secret of this key, for the sealed state (section 6.1).
    pub(crate) fn secret(&self) -> Zeroizing<[u8; 32]> {
        let mut bytes = self.key.to_bytes();
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&bytes);
        zeroize::Zeroize::zeroize(&mut bytes[..]);
        secret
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
            transferred: RwLock::default(),
        }))
    }

    pub(crate) fn transferred(&self) {
        *self.transferred.write().unwrap_or_else(|e| e.into_inner()) = true;
    }

    pub(crate) fn taken(&self) -> bool {
        *self.transferred.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn spki_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.spki).into()
    }

    /// The self-signed certificate for this key: a client compares the key with the attested
    /// `tls_spki_sha256` (section 8.1).
    pub fn self_signed(self: &Arc<Self>) -> Result<Arc<CertifiedKey>, String> {
        let retired = self.retired.read().unwrap_or_else(|e| e.into_inner());
        let transferred = self.transferred.read().unwrap_or_else(|e| e.into_inner());
        if *retired || *transferred {
            return Err("retired TLS key".into());
        }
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
        let retired = self
            .identity
            .retired
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let transferred = self
            .identity
            .transferred
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if *retired || *transferred {
            return Err(rustls::Error::General("retired TLS key".to_owned()));
        }
        let signature: Signature = self.identity.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// The connections that the listener of this module holds at once (technical
/// section 17): a quarter of the descriptors that the process limit leaves, so
/// that the rest is left to the miner's own connections.
pub fn table() -> usize {
    (crate::guest_descriptors().saturating_sub(crate::open_descriptors()) / 4).max(1)
}

pub(crate) async fn serve<L: axum::serve::Listener>(
    listener: L,
    router: axum::Router,
    certificates: Arc<dyn ResolvesServerCert>,
    stop: watch::Receiver<bool>,
) -> Result<(), String> {
    serve_with(listener, router, certificates, stop, table()).await
}

/// Serves `router` over TLS 1.3 with `certificates` until `stop`. Like
/// `axum::serve`, the listener's `accept` skips an error of one pending
/// connection and retries any other error, such as descriptor exhaustion,
/// after one second, so a failed `accept` never stops the server.
///
/// No connection is closed for its age. A new connection that finds `table`
/// connections open takes the place of the one from which no byte has come for
/// the longest among those outside a handler. If all handlers are busy the
/// newcomer gives way. This applies only to the server in this module, the
/// operator API of the miner and of the deployment module. Seller-tool
/// sockets, which carry `/v1/infer`, are served in `runtime`.
pub(crate) async fn serve_with<L: axum::serve::Listener>(
    mut listener: L,
    router: axum::Router,
    certificates: Arc<dyn ResolvesServerCert>,
    mut stop: watch::Receiver<bool>,
    table: usize,
) -> Result<(), String> {
    let acceptor = tls_acceptor(certificates)?;
    let mut connections = JoinSet::new();
    let order = Arc::new(AtomicU64::new(0));
    let mut open: Vec<(tokio::task::AbortHandle, Arc<AtomicU64>)> = Vec::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            changed = stop.changed() => { if changed.is_err() || *stop.borrow() { break; } }
            (stream, _) = listener.accept() => {
                open.retain(|(task, _)| !task.is_finished());
                if open.len() >= table {
                    let silent = open.iter().enumerate()
                        .map(|(at, (_, last))| (last.load(Ordering::Relaxed), at))
                        .filter(|&(last, _)| last != BUSY)
                        .min();
                    let Some((_, at)) = silent else { continue };
                    // Claim the slot before aborting: dispatch may race this accept.
                    if open[at].1.swap(BUSY, Ordering::Relaxed) == BUSY {
                        continue;
                    }
                    open.swap_remove(at).0.abort();
                }
                let last = Arc::new(AtomicU64::new(order.fetch_add(1, Ordering::Relaxed)));
                let (order, read) = (order.clone(), last.clone());
                let stream = tokio_util::io::InspectReader::new(stream, move |bytes: &[u8]| {
                    if !bytes.is_empty() {
                        let sequence = order.fetch_add(1, Ordering::Relaxed);
                        let _ = read.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                            (last != BUSY).then_some(sequence)
                        });
                    }
                });
                let acceptor = acceptor.clone();
                let router = router.clone();
                let slot = last.clone();
                let task = connections.spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve_tracked(stream, router, slot).await;
                    }
                });
                open.push((task, last));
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

const BUSY: u64 = u64::MAX;

#[cfg(test)]
pub(crate) async fn serve_connection<S>(stream: S, router: axum::Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_tracked(stream, router, Arc::new(AtomicU64::new(0))).await;
}

/// Keep the slot available for eviction until the handler has the entire body.
struct TrackedBody {
    body: Incoming,
    last: Arc<AtomicU64>,
}

impl hyper::body::Body for TrackedBody {
    type Data = hyper::body::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let finished = self.body.is_end_stream();
        let frame = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if !finished && frame.is_ready() && self.body.is_end_stream() && !self.claim() {
            return std::task::Poll::Pending;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

impl TrackedBody {
    fn claim(&self) -> bool {
        self.last.swap(BUSY, Ordering::Relaxed) != BUSY
    }
}

/// Serves one HTTP/1.1 request and closes the connection, so pipelined
/// requests are never answered. The exit of a finished handoff is notified
/// once its answer is written (section 6.2).
async fn serve_tracked<S>(stream: S, router: axum::Router, last: Arc<AtomicU64>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let exit = Arc::new(std::sync::Mutex::new(None));
    let exits = exit.clone();
    let router = hyper_util::service::TowerToHyperService::new(router);
    let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
        let last = last.clone();
        let router = router.clone();
        let exits = exits.clone();
        Handoff::new(async move {
            let previous = last.load(Ordering::Relaxed);
            let request = request.map(|body| TrackedBody {
                body,
                last: last.clone(),
            });
            if hyper::body::Body::is_end_stream(request.body()) && !request.body().claim() {
                // The listener has already claimed this connection for cancellation.
                return std::future::pending().await;
            }
            let mut response = router.call(request).await;
            last.store(previous, Ordering::Relaxed);
            if let Ok(response) = &mut response {
                let handoff = response.extensions_mut().remove::<crate::handoff::Exit>();
                *exits.lock().unwrap_or_else(|e| e.into_inner()) = handoff;
            }
            response
        })
    });
    let written = hyper::server::conn::http1::Builder::new()
        .header_read_timeout(None)
        .keep_alive(false)
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await;
    let handoff = exit.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let (Ok(()), Some(crate::handoff::Exit(exit))) = (written, handoff) {
        exit.notify_one();
    }
}

/// T §5: the miner's TLS key is held only in a type that wipes it on release.
#[cfg(test)]
#[test]
fn t5_the_type_of_the_tls_key_wipes_it_on_release() {
    fn wiped(_: &impl zeroize::ZeroizeOnDrop) {}
    wiped(&*TlsIdentity::new().unwrap().key);
    wiped(&TlsIdentity::new().unwrap().secret());
}
