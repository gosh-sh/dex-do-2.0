use crate::{
    calls::offer_request,
    evidence::{self, Connection, Handoff},
    state::{decode_hex, strict_json, BookStep, Shared, REQUEST_BODY, UNPAID},
    Action, Admission, BookAccount, BuyerRequest, Event, GuestClock, Seller, SellerError,
    WalletCall,
};
use async_trait::async_trait;
use axum::body::Body;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{Stream, StreamExt};
use hyper::{body::Incoming, service::service_fn, Request, Response};
use p256::ecdsa::{signature::Signer as _, Signature as P256Signature, SigningKey};
use rand_core::{OsRng, RngCore};
use rustls::{
    pki_types::SubjectPublicKeyInfoDer,
    sign::{CertifiedKey, Signer, SigningKey as RustlsSigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use sandbox_records::Record as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::Infallible,
    fmt,
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tee_confidential_verify::release_profile;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, Semaphore},
    task::JoinSet,
    time::Instant,
};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "wallet_nonce_tests.rs"]
mod wallet_nonce_tests;

#[cfg(test)]
#[path = "evidence_tests.rs"]
mod evidence_tests;

pub struct ChainUpdate {
    /// The events of the subscription through the newest block that no
    /// earlier update brought.
    pub events: Vec<Event>,
    /// Latest authenticated chain time, the newest block's time in
    /// milliseconds, distinct from historical event times (P13).
    pub block_time_ms: u64,
}

/// W1, P19: an external message that the node did not take for certain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The node refused the message or it left the queue without being consumed (AVM SDK
    /// `statuses-and-errors.md`), with the node's text, or it was never sent: it had no effect
    /// and its nonce stays unused.
    Refused(String),
    /// Nothing shows a refusal, such as a lost answer or a message not yet final: it may still
    /// run, and only its native outcome decides it. A sent message has the hash and the node
    /// that queued it, where `network-status` reads its status (AVM SDK `network.md`).
    Unknown {
        message_hash: Option<String>,
        node: Option<String>,
    },
}
/// Retry only when a later block and a fresh nonce can resolve the refusal.
pub fn retry_wallet_refusal(reason: &str) -> bool {
    matches!(reason, "NonceReplay" | "MessageExpired")
}

impl SendError {
    /// A message that may run but whose hash and node are not known.
    pub fn unknown() -> Self {
        SendError::Unknown {
            message_hash: None,
            node: None,
        }
    }
}
impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::Refused(text) => f.write_str(text),
            SendError::Unknown { .. } => f.write_str("no answer of the node"),
        }
    }
}

/// An initialized account's native balances and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAccount {
    pub shell: u128,
    pub nackl: u128,
    pub data: Vec<u8>,
    /// The time of the block of this state in milliseconds: the node that gives it can be behind
    /// the events. `u64::MAX` where both come from one state.
    pub time_ms: u64,
}

/// The measured image supplies this adapter with fixed TLS node origins.
/// `next_events` waits for a new event batch or chain watermark; `id` values
/// remain stable when history is replayed. Wallet bytes use the network's own
/// standard format, interpreted and signed only by this adapter.
#[async_trait]
pub trait Chain: Send + Sync {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String>;
    /// K1, W3: the address of the wallet of this public key on this adapter's network; `None`
    /// when the adapter does not derive it.
    fn wallet_address(&self, _key: &[u8; 32]) -> Option<[u8; 64]> {
        None
    }
    /// X6: the id of the network this adapter reads and submits to; `None`
    /// while unknown.
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    /// Follow the seller's Wallet and Book business events, and, with an approved release,
    /// its Sandbox Service and verified orders. Trusted adapters supply only authenticated
    /// seller rows for these views. Adapters without these routes may omit the rows.
    fn observe_seller(
        &self,
        _wallet: [u8; 64],
        _key: &[u8; 32],
        _sandbox: Option<&sandbox_records::NetworkRelease>,
    ) {
    }
    /// K1: the canonical Book address of this model on the adapter's network, if known.
    fn book_address(&self, _model: &str) -> Option<[u8; 64]> {
        None
    }
    /// X1: the Wallet's native SHELL balance from the authenticated account read.
    /// None means the balance is unavailable, including for an absent account.
    async fn wallet_balance(&self, _wallet: [u8; 64]) -> Option<u128> {
        None
    }
    /// P3, P19: recover ingress facts omitted from the initial Wallet
    /// history for the nonces of certificates restored from sealed state.
    async fn restored_calls(&self, _nonces: &[u64]) -> Result<Vec<Event>, String> {
        Ok(Vec::new())
    }
    /// Reads a batch for startup, before the runtime serves deal lookups.
    async fn next_events(&self) -> Result<ChainUpdate, String>;
    /// Applies one batch to the running event view. The network adapter advances the cursors
    /// used by a deal lookup once `apply` returns (3.1, P10).
    async fn read_view(&self, apply: &mut (dyn FnMut(ChainUpdate) + Send)) -> Result<(), String> {
        apply(self.next_events().await?);
        Ok(())
    }
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String>;
    /// G8, X1: the native SHELL balance of the stream account `stream` in the
    /// authenticated account read; none when unknown.
    async fn stream_balance(&self, _stream: [u8; 64]) -> Option<u128> {
        None
    }
    /// P19: whether the account `account` is frozen in the authenticated account read; none when
    /// unknown.
    async fn frozen(&self, _account: [u8; 64]) -> Option<bool> {
        None
    }
    /// B §2 and §5: the confirmed Mining Root covers this endpoint's whole idle interval.
    async fn idle_boost_eligible(&self, _endpoint: [u8; 32], _from: u64, _through: u64) -> bool {
        false
    }
    /// P7, B5: the view also follows the book of a model that a `config`
    /// selects, from its first row.
    fn follow_book(&self, _book: [u8; 64]) {}
    /// W1: the external message of a call with this ingress nonce; a refusal
    /// carries the node's text, which names an unpaid wallet (P19).
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), SendError>;
    /// W1: operator calls report the actual nonce, including after a
    /// definitive refusal. The network adapter waits for a new block.
    async fn operator_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> (u64, Result<(), SendError>) {
        (nonce, self.wallet_send(wallet, nonce, call).await)
    }

    /// P19, AVM SDK `statuses-and-errors.md`: one `network-status` read of the message
    /// `message_hash` at `node`, the node that queued it; the node's text when the message left
    /// the queue without being consumed. Any other answer decides nothing.
    async fn message_status(&self, _node: &str, _message_hash: &str) -> Option<String> {
        None
    }
    /// P7, K1: the actual native account at the K1 address of the model's book.
    async fn book_account(&self, _model: &str) -> Result<BookAccount, String> {
        Err("no network node".into())
    }
    /// K1: the published packages of the market on this adapter's network, if known.
    fn market(&self) -> Option<tee_market_api::Shared> {
        None
    }
    /// B: the authenticated read of the initialized account at `account`; `None` without one.
    async fn native_account(&self, _account: [u8; 64]) -> Result<Option<NativeAccount>, String> {
        Err("no network node".into())
    }
    /// B: the events `name` of `account` since the chain time `from`, oldest first; with `nonce`
    /// only those whose message has it as its callback handler, which for a wallet's own `send`
    /// is its ingress nonce (G11).
    async fn account_events(
        &self,
        _account: [u8; 64],
        _name: &str,
        _from: u64,
        _nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        Err("no network node".into())
    }
    /// B §5: the seq_no of the newest block, which numbers the mining epochs.
    async fn block_seq_no(&self) -> Result<u64, String> {
        Err("no network node".into())
    }
    /// X1: whether the actual native account at `account` is initialized.
    async fn initialized(&self, _account: [u8; 64]) -> Result<bool, String> {
        Err("no network node".into())
    }
    /// P7, K2: the approved fixed amount to fund an absent Book.
    async fn book_init_funding(&self) -> Result<u128, String> {
        Err("no network node".into())
    }
    /// P7, K1, K2: the external deploy of the model's book, signed with the seller's key.
    async fn deploy_book(&self, _wallet: &[u8], _model: &str) -> Result<(), SendError> {
        Err(SendError::Refused("no network node".into()))
    }
}

/// The seller's TLS key; it persists only in the seller program's own state
/// in the miner (market P1, T §10.12).
pub struct TlsIdentity {
    key: Arc<SigningKey>,
    spki: Vec<u8>,
    certificate: Vec<u8>,
}
impl fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsIdentity")
    }
}
impl TlsIdentity {
    pub fn generate() -> Result<Self, String> {
        let key = loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            if let Ok(key) = SigningKey::from_slice(seed.as_ref()) {
                break key;
            }
        };
        Self::from_key(key)
    }
    fn from_key(key: SigningKey) -> Result<Self, String> {
        let key = Arc::new(key);
        let pair = remote_pair(key.clone())?;
        let spki = pair.public_key_der();
        let mut params = rcgen::CertificateParams::new(vec![
            "localhost".into(),
            "127.0.0.1".into(),
            "::1".into(),
        ])
        .map_err(|_| "cannot configure seller TLS certificate")?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params
            .self_signed(&pair)
            .map_err(|_| "cannot sign seller TLS certificate")?
            .der()
            .to_vec();
        Ok(Self {
            key,
            spki,
            certificate,
        })
    }
    /// Market P1, P3: restores the TLS key and the unsent certificates from
    /// `GET /v1/tool/state`, or creates the key at the first start and keeps
    /// it there with `PUT /v1/tool/state` (T §10.12).
    pub async fn load(miner_socket: PathBuf) -> Result<(Self, Value), String> {
        let miner = miner_client(miner_socket)?;
        let response = miner
            .get("http://miner/v1/tool/state")
            .send()
            .await
            .map_err(|_| "seller state unavailable")?;
        if response.status() == http::StatusCode::NOT_FOUND {
            let identity = Self::generate()?;
            let state = json!({"unsent":[]});
            put_state(&miner, &identity, &state)
                .await
                .map_err(|_| "cannot keep the seller TLS key")?;
            return Ok((identity, state));
        }
        if !response.status().is_success() {
            return Err("seller state unavailable".into());
        }
        let bytes = Zeroizing::new(
            response
                .bytes()
                .await
                .map_err(|_| "seller state unavailable")?
                .to_vec(),
        );
        let mut state = strict_json(&bytes).map_err(|_| "malformed seller state")?;
        let Some(Value::String(text)) = state.as_object_mut().and_then(|o| o.remove("tls")) else {
            return Err("malformed seller state".into());
        };
        let text = Zeroizing::new(text);
        let key = decode_hex::<32>(&text)
            .ok()
            .map(Zeroizing::new)
            .and_then(|seed| SigningKey::from_slice(seed.as_ref()).ok())
            .ok_or("malformed seller state")?;
        Ok((Self::from_key(key)?, state))
    }
    pub fn spki_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.spki).into()
    }
    pub fn certificate_der(&self) -> Vec<u8> {
        self.certificate.clone()
    }
    fn acceptor(&self) -> Result<tokio_rustls::TlsAcceptor, String> {
        // The certificate is self-signed; buyers authenticate its attested SPKI.
        let certified = Arc::new(CertifiedKey::new(
            vec![self.certificate.clone().into()],
            Arc::new(TlsSigner {
                key: self.key.clone(),
                spki: self.spki.clone(),
            }),
        ));
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "cannot configure seller TLS")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CertificateResolver(certified)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.max_early_data_size = 0;
        Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
    }
}
#[derive(Debug)]
struct CertificateResolver(Arc<CertifiedKey>);
impl rustls::server::ResolvesServerCert for CertificateResolver {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}
fn remote_pair(key: Arc<SigningKey>) -> Result<rcgen::KeyPair, String> {
    let public = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    rcgen::KeyPair::from_remote(Box::new(RemoteSigner { key, public }))
        .map_err(|_| "cannot construct seller TLS key".into())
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
        let signature: P256Signature = self.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}
#[derive(Clone)]
struct TlsSigner {
    key: Arc<SigningKey>,
    spki: Vec<u8>,
}
impl fmt::Debug for TlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsSigner")
    }
}
impl RustlsSigningKey for TlsSigner {
    fn choose_scheme(&self, schemes: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        schemes
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}
impl Signer for TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let signature: P256Signature = self.key.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

struct LocalData {
    tls_declared: bool,
    wallet_seq: Option<u64>,
    config_seq: Option<u64>,
    policy_seq: Option<u64>,
    wallet: Option<Zeroizing<Vec<u8>>>,
}
struct Completion {
    admission: Admission,
    certificate: Option<Value>,
    certified: bool,
    receipt: Option<Value>,
    request_id: Option<String>,
    /// X6: the proved C2 buyer key of a protected request, whose package is
    /// kept until acknowledged.
    protected: Option<[u8; 32]>,
}

struct PendingReceipt {
    id: String,
    stored: bool,
    sent: bool,
    /// X6.2: the core keeps a protected package until the buyer's verified
    /// acknowledgement; only then may it be deleted. X6.2: it keeps the
    /// proved C2 buyer key of its deal, which authorizes only the read and
    /// the matching acknowledgement of this receipt after the stream ends.
    protected: Option<[u8; 32]>,
    /// X6.2: the verified acknowledgement. A released protected entry keeps
    /// it with an empty id while its deal lasts, so an identical
    /// acknowledgement stays idempotent.
    acked: Option<[u8; 32]>,
}

type Receipts = HashMap<([u8; 64], u64), PendingReceipt>;

/// The parts of the seller program's Sandbox run (GOSH Sandbox §§1-5). Its module route is
/// `module_hosting::ModuleHosting`.
pub struct SandboxRun {
    pub lifecycle: crate::sandbox_run::Lifecycle,
    pub market: Arc<dyn crate::sandbox_run::Market>,
    pub hosting: Arc<dyn crate::sandbox_run::Hosting>,
    pub appraiser: Arc<dyn crate::daughter::Appraiser>,
}

pub struct Runtime {
    seller: Shared,
    miner: reqwest::Client,
    chain: Arc<dyn Chain>,
    tls: TlsIdentity,
    local: AsyncMutex<LocalData>,
    /// T §10.7: receipt IDs by stream and request number, owned by the dispatcher.
    dispatch: AsyncMutex<Receipts>,
    /// P18: wakes the one task that drains the wallet write queue.
    wake: Notify,
    /// T §10.4: wakes a tool-data read after its failure at the next read of its event view.
    chain_read: Notify,
    refresh_lock: AsyncMutex<()>,
    writes: Mutex<VecDeque<WalletCall>>,
    completions: Mutex<VecDeque<Completion>>,
    controls: Mutex<VecDeque<Action>>,
    nonce: AsyncMutex<u64>,
    /// P13: the guest clock the seller program reads and sets.
    clock: Arc<dyn GuestClock>,
    /// P17, T §6.1: a body made the miner start fresh with new keys.
    fresh: Notify,
    /// X6: the qualifications obtained for buyers.
    qualifications: evidence::Qualifications,
    /// The network, registration digest and evidence profile a test supplies.
    #[cfg(test)]
    test_identities: Mutex<Option<evidence::Signed>>,
    /// T §10.6: the buyer sockets held now, from accept until close.
    buyers: Arc<AtomicUsize>,
    /// T §10.6: the descriptors this process held when it began to serve.
    descriptors_at_serve: AtomicUsize,
}
impl Runtime {
    /// `clock` is `SystemClock` in a release image.
    pub fn new(
        seller: Seller,
        miner_socket: PathBuf,
        chain: Arc<dyn Chain>,
        tls: TlsIdentity,
        clock: Arc<dyn GuestClock>,
    ) -> Result<Arc<Self>, String> {
        let seller = seller.0;
        if seller.identities.tls_spki_sha256 != tls.spki_sha256() {
            return Err("seller TLS identity does not match the generated key".into());
        }
        let miner = miner_client(miner_socket)?;
        Ok(Arc::new(Self {
            seller,
            miner,
            chain,
            tls,
            local: AsyncMutex::new(LocalData {
                tls_declared: false,
                wallet_seq: None,
                config_seq: None,
                policy_seq: None,
                wallet: None,
            }),
            dispatch: AsyncMutex::new(Receipts::new()),
            wake: Notify::new(),
            chain_read: Notify::new(),
            refresh_lock: AsyncMutex::new(()),
            writes: Mutex::new(VecDeque::new()),
            completions: Mutex::new(VecDeque::new()),
            controls: Mutex::new(VecDeque::new()),
            nonce: AsyncMutex::new(0),
            clock,
            fresh: Notify::new(),
            qualifications: evidence::Qualifications::default(),
            #[cfg(test)]
            test_identities: Mutex::new(None),
            buyers: Arc::new(AtomicUsize::new(0)),
            descriptors_at_serve: AtomicUsize::new(0),
        }))
    }
    /// P1: the start. It first reads `wallet`, which a miner that restored
    /// its sealed slot answers (T §6.1); the view then reads the books of the
    /// wallet's offers and deals from their indexed events (3.1, P3) before
    /// the first `PUT /v1/tool/admitted` (P17). At a start without a restored
    /// slot the miner answers `503 not_ready` until that body (T §6.1) and has
    /// no keys that an offer or a deal could hold. The body comes from a view
    /// of the chain that applies only the events P17 needs, made by `seller`
    /// with that wallet key, or zero, and zero other keys. Then, in the order of P1, the seller program loads or creates
    /// its TLS key (P3, T §10.12) and publishes it, and waits for `wallet`,
    /// its tool data `seller/wallet`; the miner's `sign` key, which exists
    /// only after that body (T §6.1), comes from `GET /v1/status`. While it
    /// waits, it keeps sending the bodies P17 requires. `seller` is called
    /// with the TLS key, the wallet key and the miner key, in this order;
    /// after the state is loaded (P3), the seller program applies every event
    /// read. `clock` is `SystemClock` in a release image.
    pub async fn start(
        miner_socket: PathBuf,
        chain: Arc<dyn Chain>,
        seller: impl Fn([u8; 32], [u8; 32], [u8; 32]) -> Result<Seller, String>,
        clock: Arc<dyn GuestClock>,
    ) -> Result<Arc<Self>, String> {
        let miner = miner_client(miner_socket.clone())?;
        let wallet = restored_wallet(&miner, &*chain).await?;
        let view = seller([0; 32], wallet.unwrap_or([0; 32]), [0; 32])?.0;
        let (mut events, mut ids) = (Vec::new(), HashSet::new());
        let mut pause = 0;
        let (mut read, mut delivered) = loop {
            if let Some(sent) = admitted_step(
                &view,
                &*chain,
                &miner,
                &*clock,
                &mut events,
                &mut ids,
                &mut pause,
            )
            .await
            {
                break sent;
            }
        };
        // P1, P7: the miner's tool data answers only after that first body;
        // from now on the view of the start also reads the books of the
        // current `config`.
        know_config(&miner, &view, &*chain).await;
        // P17: a body that makes the miner start fresh during the wait for
        // `wallet` gives it a new `sign` and none of the old state, so the
        // start goes on again from the TLS key.
        let (tls, state, declared, wallet, sign) = 'keys: loop {
            let (tls, state) = TlsIdentity::load(miner_socket.clone()).await?;
            let declared = miner
                .put("http://miner/v1/tool/keys/tls_spki_sha256")
                .json(&json!({"value":hex::encode(tls.spki_sha256())}))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success());
            let (mut first, mut withdrawn) = (None, false);
            loop {
                let sign = miner_sign_key(&miner).await;
                if sign.is_some() && first.is_some() && sign != first {
                    continue 'keys;
                }
                first = first.or(sign);
                // T §9.1, §10.11, P16: this start has applied no `config`
                // yet, so an observation of an earlier start is withdrawn
                // before any handover can be signed for it.
                withdrawn = withdrawn || sale_capacity_withdrawn(&miner).await;
                if let (Some(wallet), Some(sign), true) =
                    (wallet_key(&miner, &*chain).await, sign, withdrawn)
                {
                    break 'keys (tls, state, declared, wallet, sign);
                }
                if let Some(sent) = admitted_step(
                    &view,
                    &*chain,
                    &miner,
                    &*clock,
                    &mut events,
                    &mut ids,
                    &mut pause,
                )
                .await
                {
                    // T §10.13: a refresh or a clearing with no greater
                    // `critical_at` than the delivered body keeps the keys.
                    let greater = sent.1["critical_at"].as_u64().is_some_and(|critical_at| {
                        critical_at > delivered["critical_at"].as_u64().unwrap_or(0)
                    });
                    (read, delivered) = sent;
                    if first.is_none() && greater {
                        // No `sign` was read before this body: start again.
                        continue 'keys;
                    }
                }
            }
        };
        let mut seller = seller(tls.spki_sha256(), wallet, sign)?;
        seller
            .restore_state(&state)
            .map_err(|_| "malformed seller state")?;
        let nonces: Vec<_> = state["unsent"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v["nonce"].as_u64())
            .collect();
        // M §5.8: a failed Wallet page is a failed startup read.
        let calls = loop {
            match chain.restored_calls(&nonces).await {
                Ok(calls) => break calls,
                Err(_) => tokio::time::sleep(failed_read_pause(&mut pause, &view, &*clock)).await,
            }
        };
        for call in calls.into_iter().rev() {
            if ids.insert(call.id.clone()) {
                let at = events.partition_point(|event| event.block_time < call.block_time);
                events.insert(at, call);
            }
        }
        let runtime = Self::new(seller, miner_socket, chain, tls, clock)?;
        runtime.local.lock().await.tls_declared = declared;
        // P13: the read that gave the delivered body. That
        // read already set the guest clock, which is never set back; P10:
        // the view's lag runs from that read, not from the miner calls.
        runtime.seller.clock_started(&view);
        // P7: the books of the models that the accepted `config` selects are
        // known before the events of this start apply; the first refresh
        // installs the config as usual (T §10.4).
        know_config(&runtime.miner, &runtime.seller, &*runtime.chain).await;
        let _ = runtime.seller.apply_update(read, events, &*runtime.clock);
        // P17: that body was this start's.
        runtime.seller.admitted_delivered(delivered);
        Ok(runtime)
    }
    /// P3, T §10.7: stores unsent certificates with the TLS key and marks
    /// the tracked certificates as stored. A `413 too_large` stops admission
    /// until the state shrinks and a store succeeds (T §15, P10); it still
    /// permits sending certificates from memory only when the miner does not
    /// seal (M P10, T §10.7).
    async fn save_state(&self, receipts: &mut Receipts) -> bool {
        // M P10: a withheld send tries the store again until it fits.
        if self.seller.withholding() {
            self.seller.retry_state();
        }
        let Some(state) = self.seller.take_state() else {
            return !self.seller.withholding();
        };
        match put_state(&self.miner, &self.tls, &state).await {
            Ok(()) => {
                self.seller.state_refused(false);
                // Only this dispatcher adds tracked certificates. A snapshot
                // includes each one unless its stream recorded it or ended.
                for receipt in receipts.values_mut() {
                    receipt.stored = true;
                }
                true
            }
            Err(error) if error.status == 413 => {
                self.seller.state_refused(true);
                !self.seller.withholding()
            }
            Err(_) => {
                self.seller.unsent_failed();
                false
            }
        }
    }
    fn receipt_sent(receipts: &mut Receipts, call: &WalletCall) {
        if !matches!(call.method.as_str(), "invoice" | "refusal") {
            return;
        }
        if let Some(receipt) = call.body["n"]
            .as_u64()
            .and_then(|n| receipts.get_mut(&(call.to, n)))
        {
            receipt.sent = true;
        }
    }

    /// G8, X1: each deal's actual native balance, read after the event view; P19: so is the state
    /// of each frozen contract that refused a call.
    async fn read_accounts(&self) {
        for stream in self.seller.streams() {
            let balance = self.chain.stream_balance(stream).await;
            self.seller.stream_balance(&stream, balance);
        }
        for account in self.seller.frozen_accounts() {
            if self.chain.frozen(account).await == Some(false) {
                self.seller.unfrozen(&account);
            }
        }
    }

    pub async fn refresh(&self) -> Result<(), SellerError> {
        let _refresh = self.refresh_lock.lock().await;
        let local = self.refresh_local(true).await;
        let mut clock = Ok(());
        self.chain
            .read_view(&mut |update| clock = self.apply_update(update))
            .await
            .map_err(|_| SellerError::not_ready())?;
        self.read_accounts().await;
        self.dispatch_actions().await?;
        local?;
        clock
    }

    /// P11: the receipt kept with the certificate of request `n` of `stream`.
    pub fn kept_receipt(&self, stream: &[u8; 64], n: u64) -> Option<Value> {
        self.seller.kept_receipt(stream, n)
    }

    async fn refresh_local(&self, refresh_status: bool) -> Result<(), SellerError> {
        let mut local = self.local.lock().await;
        let mut changed = false;
        if !local.tls_declared {
            self.declare("tls_spki_sha256", self.tls.spki_sha256())
                .await?;
            local.tls_declared = true;
            changed = true;
        }
        for name in ["wallet", "policy", "config"] {
            let response = self
                .miner
                .get(format!("http://miner/v1/tool/data/{name}"))
                .send()
                .await
                .map_err(|_| SellerError::not_ready())?;
            // T §15: the policy resend is optional; without it the wallet and
            // config are still installed.
            if response.status() == http::StatusCode::NOT_FOUND
                || (name == "policy" && !response.status().is_success())
            {
                continue;
            }
            if !response.status().is_success() {
                return Err(SellerError::not_ready());
            }
            let seq = response
                .headers()
                .get("miner-seq")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(SellerError::not_ready)?;
            let previous = match name {
                "wallet" => local.wallet_seq,
                "config" => local.config_seq,
                _ => local.policy_seq,
            };
            if previous == Some(seq) {
                continue;
            }
            if previous.is_some_and(|previous| seq <= previous) {
                return Err(SellerError::not_ready());
            }
            let bytes = response
                .bytes()
                .await
                .map_err(|_| SellerError::not_ready())?
                .to_vec();
            if name == "wallet" {
                let wallet = Zeroizing::new(bytes);
                let key = self
                    .chain
                    .wallet_public_key(&wallet)
                    .map_err(|_| SellerError::not_ready())?;
                if key != self.seller.identities.wallet {
                    return Err(SellerError::not_ready());
                }
                self.declare("wallet_ed25519", key).await?;
                local.wallet = Some(wallet);
                local.wallet_seq = Some(seq);
                changed = true;
            } else if name == "policy" {
                // K4, T §15: the operator's resend is an untrusted public
                // opening; WASM without its stated BLAKE3 code hash or a valid
                // opening opens nothing, and the WASM is not kept.
                if let Some(wasm) = policy_wasm(&bytes) {
                    self.seller.verifier_executable(&wasm);
                }
                local.policy_seq = Some(seq);
                changed = true;
            } else {
                // T §10.4, P2: rejected data is never installed and is not the
                // applied sequence; the previous valid config keeps serving and
                // the data is read again at the next read of the event view.
                for book in self.seller.configure(&bytes)? {
                    self.chain.follow_book(book);
                }
                // T §9.1, §10.13: the applied sequence and its sale
                // allocation go to the core on the exclusive socket.
                let observation = self.seller.sale_capacity(seq);
                let response = self
                    .miner
                    .put("http://miner/v1/tool/admitted")
                    .json(&observation)
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    return Err(SellerError::not_ready());
                }
                self.seller.capacity_applied(seq, observation);
                local.config_seq = Some(seq);
                changed = true;
            }
        }
        drop(local);
        if changed || refresh_status {
            self.refresh_status().await
        } else {
            Ok(())
        }
    }
    /// T §10.4: answers once the data under `name` has a `Miner-Seq` above
    /// `seen`, with that sequence.
    async fn wait_tool_data(&self, name: &str, seen: u64) -> Result<u64, SellerError> {
        let response = self
            .miner
            .get(format!("http://miner/v1/tool/data/{name}"))
            .header("miner-seq", seen.to_string())
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if !response.status().is_success() {
            return Err(SellerError::not_ready());
        }
        response
            .headers()
            .get("miner-seq")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(SellerError::not_ready)
    }
    async fn declare(&self, purpose: &str, value: [u8; 32]) -> Result<(), SellerError> {
        let response = self
            .miner
            .put(format!("http://miner/v1/tool/keys/{purpose}"))
            .json(&json!({"value":hex::encode(value)}))
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(SellerError::not_ready())
        }
    }
    async fn refresh_status(&self) -> Result<(), SellerError> {
        let read = self.seller.begin_status_read()?;
        let response = self
            .miner
            .get("http://miner/v1/status")
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if !response.status().is_success() {
            return Err(SellerError::not_ready());
        }
        let value = strict_json(
            &response
                .bytes()
                .await
                .map_err(|_| SellerError::not_ready())?,
        )?;
        self.seller.update_status_from_read(read, value)
    }
    fn apply_update(&self, update: ChainUpdate) -> Result<(), SellerError> {
        self.seller
            .apply_update(update.block_time_ms, update.events, &*self.clock)
    }
    /// P13: the guest time in seconds at a use of the clock.
    fn now(&self) -> u64 {
        self.clock.now_ms() / 1000
    }
    /// P10: the guest kernel's monotonic clock in milliseconds.
    fn mono(&self) -> u64 {
        self.clock.monotonic_ms()
    }

    async fn dispatch_actions(&self) -> Result<(), SellerError> {
        let mut receipts = self.dispatch.lock().await;
        let mut failed = false;
        // T section 10.9: each held probe claim asks for its group's outcome
        // once in each dispatch, so its slots return as soon as it ended.
        self.seller.claims_due();
        // X6: a deal's qualifications end with the deal.
        self.qualifications
            .forget(|deal| self.seller.deal_parties(deal).is_none());
        // P3, T §15: each finished certificate goes into the kept unsent
        // certificates whatever the clock; sending decides the rest.
        let completions =
            std::mem::take(&mut *self.completions.lock().unwrap_or_else(|e| e.into_inner()));
        // T §10.7: a receipt without a kept certificate can be deleted.
        let mut deletes = Vec::new();
        for completion in completions {
            let key = (completion.admission.deal, completion.admission.n);
            let protected = completion.protected;
            match self.seller.finish(
                &completion.admission,
                completion.certificate,
                completion.certified,
                completion.receipt,
            ) {
                Ok(calls) => {
                    if let Some(id) = completion.request_id {
                        if calls.is_empty() && protected.is_none() {
                            deletes.push(id);
                        } else {
                            // X6.2: a protected receipt without a kept
                            // certificate waits only for its acknowledgement.
                            let kept = !calls.is_empty();
                            receipts.insert(
                                key,
                                PendingReceipt {
                                    id,
                                    stored: !kept,
                                    sent: !kept,
                                    protected,
                                    acked: None,
                                },
                            );
                        }
                    }
                    self.writes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .extend(calls)
                }
                Err(_) => {
                    deletes.extend(completion.request_id);
                    failed = true
                }
            }
        }
        // A failing control action is tried again in the next dispatch; the
        // others still run (P16).
        let mut retry = Vec::new();
        loop {
            let mut actions =
                std::mem::take(&mut *self.controls.lock().unwrap_or_else(|e| e.into_inner()));
            actions.extend(self.seller.tick(self.now(), self.mono()));
            if actions.is_empty() {
                break;
            }
            let mut controls = Vec::new();
            for action in actions {
                if let Action::Wallet(call) = action {
                    self.writes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(call);
                } else {
                    controls.push(action);
                }
            }
            for action in controls {
                if self.run_control(&action).await.is_err() {
                    retry.push(action);
                    failed = true;
                }
            }
        }
        self.controls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(retry);
        // T §15, §10.12: try to store the certificate before sending it.
        // After a failed `PUT` other than `413`, the next dispatch saves again.
        let can_send = self.save_state(&mut receipts).await;
        // P19: an unpaid wallet sends nothing before a newer block.
        let count = if self.seller.wallet_unpaid() {
            0
        } else {
            self.writes.lock().unwrap_or_else(|e| e.into_inner()).len()
        };
        for _ in 0..count {
            let Some(call) = self
                .writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
            else {
                break;
            };
            if !can_send && matches!(call.method.as_str(), "invoice" | "refusal") {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            }
            if !self.seller.call_allowed(&call, self.now(), self.mono()) {
                // P3, P6: a kept certificate waits, for example for a
                // renewed registration, until its deal ends.
                if self.seller.kept_unsent(&call) {
                    self.writes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(call);
                } else {
                    self.seller.dropped(&call);
                }
                continue;
            }
            // P8, P16: the next `sell` of an offer, or handover of a deal, waits
            // for the outcome of the one before.
            if !self.seller.flight_free(&call) {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                continue;
            }
            let mut nonce = self.nonce.lock().await;
            let Ok(next_nonce) = wallet_nonce(*nonce, self.clock.now_ms()) else {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            };
            let local = self.local.lock().await;
            let Some(wallet) = local.wallet.as_ref() else {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            };
            // Reserve even an uncertain send's nonce: a lost reply does not
            // prove that the standard wallet rejected the external message.
            if !self
                .seller
                .begin_send(&call, next_nonce, self.now(), self.mono())
            {
                self.seller.dropped(&call);
                continue;
            }
            // M P10, P19: a sealing miner stores the nonce with the
            // certificate before the send that uses it.
            if self.seller.record_nonce(&call, next_nonce) && !self.save_state(&mut receipts).await
            {
                self.seller.flight_unsent(next_nonce);
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            }
            *nonce = next_nonce;
            match self
                .chain
                .wallet_send(wallet, next_nonce, call.clone())
                .await
            {
                // P19: nothing shows that the node refused the call, which may
                // still run, so it stays in flight with its nonce until its
                // native outcome; it is not sent again on silence.
                Err(SendError::Unknown { .. }) => {
                    failed = true;
                }
                Err(SendError::Refused(error)) => {
                    // P19: the call never ran, so its attempt ends; an unpaid
                    // wallet keeps the call first and sends nothing else in
                    // this pass.
                    let unpaid = error.contains(UNPAID);
                    self.seller.flight_unsent(next_nonce);
                    let mut writes = self.writes.lock().unwrap_or_else(|e| e.into_inner());
                    if unpaid {
                        writes.push_front(call);
                    } else {
                        writes.push_back(call);
                    }
                    drop(writes);
                    failed = true;
                    if unpaid {
                        self.seller.unpaid(&error);
                        break;
                    }
                }
                Ok(()) => {
                    self.seller.paid();
                    Self::receipt_sent(&mut receipts, &call);
                }
            }
            drop(local);
            drop(nonce);
        }
        self.save_state(&mut receipts).await;
        // A wallet send after 413 leaves the receipt pending until a PUT
        // stores its certificate or the stream records it or ends.
        receipts.retain(|(stream, n), receipt| {
            let ready = (receipt.sent && receipt.stored
                || self.seller.kept_receipt(stream, *n).is_none())
                && (receipt.protected.is_none() || receipt.acked.is_some());
            if ready && !receipt.id.is_empty() {
                deletes.push(std::mem::take(&mut receipt.id));
            }
            !ready || receipt.protected.is_some() && self.seller.deal_parties(stream).is_some()
        });
        for id in deletes {
            let _ = self
                .miner
                .delete(format!("http://miner/v1/receipts/{id}"))
                .send()
                .await;
        }
        if failed {
            Err(SellerError::not_ready())
        } else {
            Ok(())
        }
    }

    /// W1, P19, GOSH Sandbox §5: one Sandbox call of the seller wallet, in the same nonce order
    /// as the market's calls. Only a node's refusal, or nothing sent, is a refusal; a lost answer
    /// is unknown and its nonce stays used.
    pub async fn sandbox_send(&self, call: WalletCall) -> crate::sandbox_run::Submission {
        use crate::sandbox::Outcome;
        use crate::sandbox_run::Submission;
        let not_sent = Submission {
            outcome: Outcome::Refused,
            nonce: None,
            status: None,
        };
        let mut nonce = self.nonce.lock().await;
        let Ok(next_nonce) = wallet_nonce(*nonce, self.clock.now_ms()) else {
            return not_sent;
        };
        let local = self.local.lock().await;
        let Some(wallet) = local.wallet.as_ref() else {
            return not_sent;
        };
        *nonce = next_nonce;
        let (actual, sent) = self.chain.operator_send(wallet, next_nonce, call).await;
        *nonce = actual;
        Submission::of(actual, sent)
    }

    /// P1: the wallet key, once the miner's tool data gave it.
    pub(crate) async fn wallet(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.local.lock().await.wallet.clone()
    }

    /// P17: the `critical_at` of the last body that the miner accepted.
    pub(crate) fn accepted_critical_at(&self) -> u64 {
        self.seller.accepted_critical_at()
    }

    async fn run_control(&self, action: &Action) -> Result<(), SellerError> {
        match action {
            Action::SignOffer { model, body } if !self.seller.pending_offer(model, body) => {
                return Ok(())
            }
            Action::Handover { stream, .. } if !self.seller.needs_handover(stream) => {
                self.seller.handover_skipped(stream);
                return Ok(());
            }
            Action::Book { model } if !self.seller.lacks_book(model) => return Ok(()),
            Action::Admitted { body } if !self.seller.admitted_latest(body) => return Ok(()),
            // T §10.13: the local opening; a failed install is sent again
            // with the next release view.
            Action::LocalOpening { body } => {
                let response = self
                    .miner
                    .put("http://miner/v1/tool/admitted")
                    .json(body)
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    self.seller.admitted_failed();
                    return Err(SellerError::not_ready());
                }
                return Ok(());
            }
            // T section 10.9: a held probe claim; the answer of a group that
            // ended or was deferred releases it, and without one it stays
            // held and is sent again at the next dispatch.
            Action::ProbeClaim { body } => {
                let reply = match self
                    .miner
                    .put("http://miner/v1/tool/admitted")
                    .json(body)
                    .send()
                    .await
                {
                    Ok(response) if response.status().is_success() => response
                        .bytes()
                        .await
                        .ok()
                        .and_then(|bytes| strict_json(&bytes).ok()),
                    _ => None,
                };
                if let Some(reply) = reply {
                    self.seller.probe_claim_answer(body, &reply);
                }
                return Ok(());
            }
            // T §9.1: the changed counts, or `null`, on the exclusive socket.
            // They never follow the observation of a `config` applied since: the install of one
            // holds the same lock until the miner took its own (§10.11).
            Action::SaleCapacity { body } => {
                let _local = self.local.lock().await;
                if !self.seller.capacity_latest(body) {
                    return Ok(());
                }
                let response = self
                    .miner
                    .put("http://miner/v1/tool/admitted")
                    .json(body)
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                return if response.status().is_success() {
                    Ok(())
                } else {
                    Err(SellerError::not_ready())
                };
            }
            Action::Admitted { body } => {
                // P17: the body the event view gives now, while the guest
                // clock is set (P13).
                let response = self
                    .miner
                    .put("http://miner/v1/tool/admitted")
                    .json(body)
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    return Err(SellerError::not_ready());
                }
                // T §10.13: a refresh or a clearing keeps the miner's keys.
                if self.seller.admitted_keeps_keys(body) {
                    return Ok(());
                }
                // T §6.1: a body with a greater `critical_at` than the miner's
                // key mark makes it start fresh with new keys and no tool
                // data; then the seller program repeats its start (P17, P1).
                let sign = miner_sign_key(&self.miner)
                    .await
                    .ok_or_else(SellerError::not_ready)?;
                if sign == self.seller.identities.miner {
                    self.seller.admitted_accepted(body);
                } else {
                    self.fresh.notify_one();
                }
                return Ok(());
            }
            _ => {}
        }
        match action {
            Action::Attest { nonce } => {
                if !self.seller.pending_attestation(nonce, self.now()) {
                    return Ok(());
                }
                let response = self
                    .miner
                    .post("http://miner/v1/attest")
                    .json(&json!({"nonce":hex::encode(nonce)}))
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    return Err(SellerError::not_ready());
                }
                let report = strict_json(
                    &response
                        .bytes()
                        .await
                        .map_err(|_| SellerError::not_ready())?,
                )?;
                self.seller.attested_for(nonce, report, self.now())
            }
            Action::SignOffer { model, body } => {
                let mut signed = body.clone();
                if body["boost_previous_signed_at"].as_u64().unwrap_or(0) != 0 {
                    let interval = self.seller.idle_boost_interval(model, body);
                    let eligible = if let Some((endpoint, from, through)) = interval {
                        self.chain
                            .idle_boost_eligible(endpoint, from, through)
                            .await
                    } else {
                        false
                    };
                    if !self.seller.pending_offer(model, body) {
                        return Ok(());
                    }
                    if !eligible || self.seller.idle_boost_interval(model, body) != interval {
                        signed["boost_previous_signed_at"] = json!(0);
                        signed["boost_through"] = json!(0);
                    }
                }
                let response = self
                    .miner
                    .post("http://miner/v1/offer")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(offer_request(&signed)?)
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    // P8: the core checks current qualification when signing.
                    // A refused renewal can expose a changed credential or route.
                    let _ = self.refresh_status().await;
                    return Err(SellerError::not_ready());
                }
                let reply = if let Some(selected) = signed.get("tee_profile_sha256") {
                    let endpoint = signed["provider"]
                        .as_str()
                        .ok_or_else(SellerError::malformed)?;
                    let profile =
                        release_profile(endpoint, model).ok_or_else(SellerError::not_ready)?;
                    if *selected != hex::encode(profile.profile.sha256()) {
                        return Err(SellerError::not_ready());
                    }
                    strict_json(&bounded_tool_reply(response, profile.package_bytes).await?)?
                } else {
                    strict_json(
                        &response
                            .bytes()
                            .await
                            .map_err(|_| SellerError::not_ready())?,
                    )?
                };
                self.seller
                    .signed_offer_for(model, body, signed, reply, self.now(), self.mono())
            }
            Action::Handover {
                stream,
                buyer_box_pubkey,
            } => {
                let address_changes = self.seller.address_changes();
                let response = self
                    .miner
                    .post("http://miner/v1/handover")
                    .json(&json!({"stream":hex::encode(stream),
                        "buyer_box_pubkey":hex::encode(buyer_box_pubkey)}))
                    .send()
                    .await
                    .map_err(|_| SellerError::not_ready())?;
                if !response.status().is_success() {
                    return Err(SellerError::not_ready());
                }
                let reply = strict_json(
                    &response
                        .bytes()
                        .await
                        .map_err(|_| SellerError::not_ready())?,
                )?;
                self.seller.handover_signed(*stream, reply, address_changes)
            }
            // P7: the book's actual native account decides: an absent book is funded, a funded
            // one without code is deployed, one with code exists. A failed read, a funded book
            // that still reads absent, or a deploy without a native outcome is read again; the
            // original deploy is awaited at its node, and only its definitive rejection lets
            // another deploy go out.
            Action::Book { model } => {
                let account = self.chain.book_account(model).await;
                self.seller.book_read(model, account.is_ok());
                let account = account.map_err(|_| SellerError::not_ready())?;
                let funding = match account {
                    BookAccount::Absent => self.chain.book_init_funding().await,
                    _ => Ok(0),
                };
                let funding = funding.map_err(|_| SellerError::not_ready())?;
                match self.seller.book_step(model, account, funding) {
                    BookStep::Done => Ok(()),
                    BookStep::Wait => Err(SellerError::not_ready()),
                    BookStep::Await { node, message_hash } => {
                        let status = self.chain.message_status(&node, &message_hash).await;
                        if status.is_some() {
                            self.seller.book_deploy_refused(model);
                        }
                        Err(SellerError::not_ready())
                    }
                    BookStep::Deploy => {
                        let local = self.local.lock().await;
                        let wallet = local.wallet.as_ref().ok_or_else(SellerError::not_ready)?;
                        match self.chain.deploy_book(wallet, model).await {
                            Ok(()) => return Ok(()),
                            Err(SendError::Unknown { message_hash, node }) => {
                                self.seller
                                    .book_deploy_pending(model, node.zip(message_hash));
                            }
                            Err(SendError::Refused(_)) => {}
                        }
                        Err(SellerError::not_ready())
                    }
                }
            }
            Action::Wallet(_)
            | Action::Admitted { .. }
            | Action::LocalOpening { .. }
            | Action::SaleCapacity { .. }
            | Action::ProbeClaim { .. } => Ok(()),
        }
    }

    /// Serves buyers until the miner starts fresh (P17, T §6.1); then it
    /// returns the listener, and the caller repeats the start (P1) with it.
    /// The deals made with the old keys are not served (P3).
    /// GOSH Sandbox §§1-5: `serve` and, beside it, the seller program's Sandbox run
    /// (`sandbox_run::run`) with the hosting route it is given, once `sandbox` gives it. The
    /// serving ends both.
    pub async fn serve_with_sandbox(
        self: Arc<Self>,
        listener: TcpListener,
        sandbox: impl std::future::Future<Output = SandboxRun>,
    ) -> Result<TcpListener, String> {
        let run = async {
            let SandboxRun {
                lifecycle,
                market,
                hosting,
                appraiser,
            } = sandbox.await;
            crate::sandbox_run::run(lifecycle, &*market, &*hosting, &*appraiser).await
        };
        tokio::select! {
            served = self.serve(listener) => served,
            () = run => Err("the Sandbox run ended".into()),
        }
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<TcpListener, String> {
        let acceptor = self.tls.acceptor()?;
        self.descriptors_at_serve
            .store(open_descriptors(), Ordering::SeqCst);
        let mut tasks = JoinSet::new();
        let drain = self.clone();
        tasks.spawn(async move {
            // P18: one task drains the wallet write queue. Wake-ups that come
            // while it drains make one more drain; nothing waits for it.
            loop {
                drain.wake.notified().await;
                let _ = drain.dispatch_actions().await;
            }
        });
        let background = self.clone();
        tasks.spawn(async move {
            let mut pause = 0;
            let mut apply = |update| {
                // T §10.4: a failed tool-data read or install is
                // retried at the next read of the event view.
                background.chain_read.notify_waiters();
                let _ = background.apply_update(update);
            };
            loop {
                match background.chain.read_view(&mut apply).await {
                    Ok(()) => {
                        pause = 0;
                        background.read_accounts().await;
                        // P10: the event view waits only for the chain.
                        background.wake.notify_one();
                        // P8: while a model of `config` has no passed probe in
                        // the status read last, each read of the event view
                        // also reads the status.
                        if background.seller.probing() && background.refresh_status().await.is_ok()
                        {
                            background.wake.notify_one();
                        }
                        // The next read starts at once; the adapter waits for
                        // a newer block (`TEE_Market.md` §7: event delivery
                        // that needs no frequent polling).
                    }
                    Err(_) => {
                        let wait =
                            failed_read_pause(&mut pause, &background.seller, &*background.clock);
                        tokio::time::sleep(wait).await;
                    }
                }
            }
        });
        for name in ["wallet", "config", "policy"] {
            let tool_updates = self.clone();
            tasks.spawn(async move {
                let mut seen = 0;
                loop {
                    // T §10.4: the read waits until the data changes; after a
                    // failed read or install, the next read of the event view retries.
                    match tool_updates.wait_tool_data(name, seen).await {
                        Ok(seq)
                            if seq > seen && tool_updates.refresh_local(false).await.is_ok() =>
                        {
                            seen = seq;
                            tool_updates.wake.notify_one();
                        }
                        _ => tool_updates.chain_read.notified().await,
                    }
                }
            });
        }
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                result = accept_buyer(&listener) => {
                    match result {
                        // T §10.6: a connection beyond the budget is closed
                        // before any of its bytes is read.
                        Ok(stream) => if let Some(held) = self.hold_buyer() {
                            let acceptor = acceptor.clone();
                            let runtime = self.clone();
                            connections.spawn(async move {
                                let _held = held;
                                let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await else { return; };
                                let expired = Arc::new(Notify::new());
                                let late = expired.clone();
                                let bounds = Arc::new(ConnectionBounds::new());
                                let limits = bounds.clone();
                                let connection = Connection::new(stream);
                                let progress = ProgressIo { stream: connection.clone(), bounds: bounds.clone() };
                                // P9: hyper reads the next request only after the
                                // previous response ended; the head bound runs
                                // from the head's first byte (ConnectionBounds).
                                let service = service_fn(move |request| {
                                    let runtime = runtime.clone(); let late = late.clone();
                                    let bounds = bounds.clone();
                                    let connection = connection.clone();
                                    async move {
                                        let head_deadline = bounds.head_ended();
                                        let response = runtime.handle(request, head_deadline, late, bounds.clone(), connection).await;
                                        bounds.begin(Instant::now() + Duration::from_secs(600));
                                        Ok::<_, Infallible>(response.map(|body| Body::new(Ending { body, bounds })))
                                    }
                                });
                                let connection = hyper::server::conn::http1::Builder::new()
                                    .header_read_timeout(None)
                                    .serve_connection(hyper_util::rt::TokioIo::new(progress), service);
                                tokio::select! { _ = connection => {}, _ = expired.notified() => {}, _ = limits.expired() => {} }
                            });
                        }
                        Err(error) => tokio::select! {
                            _ = after_accept_error(&error, &mut connections) => {}
                            _ = self.fresh.notified() => return Ok(listener),
                        },
                    }
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                _ = self.fresh.notified() => return Ok(listener),
            }
        }
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        head_deadline: Instant,
        expired: Arc<Notify>,
        bounds: Arc<ConnectionBounds>,
        connection: Connection,
    ) -> Response<Body> {
        let body_deadline = Instant::now() + Duration::from_secs(30);
        // T §10.6, M P10: the body's buffer is reserved within the aggregate
        // budget before it is read; without room, the receipt-free
        // `503 not_ready` before admission, and `n` is not consumed.
        let Some(reservation) = self.reserve_body(&request) else {
            return error_response(SellerError::not_ready());
        };
        // Consume a late body before validating headers so timeout never turns
        // into an early JSON response to a peer that has not sent its request.
        let (parts, body) = request.into_parts();
        // T §10.6: the body is read into the one buffer that its reservation
        // covers, without a second copy.
        let reserved = reservation.bytes;
        let read = async move {
            let mut stream = Body::new(body).into_data_stream();
            let mut bytes = Vec::with_capacity(reserved);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| ())?;
                if bytes.len() + chunk.len() > reserved {
                    return Err(());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        };
        let bytes = match tokio::time::timeout_at(body_deadline, read).await {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => return error_response(SellerError::new(413, "too_large")),
            Err(_) => {
                expired.notify_one();
                return pending_response().await;
            }
        };
        if parts.method != http::Method::POST
            || parts.uri.query().is_some()
            || parts.version != http::Version::HTTP_11
        {
            return error_response(SellerError::malformed());
        }
        match parts.uri.path() {
            "/v1/chat/completions" => {}
            path @ ("/v1/sandbox/qualify" | "/v1/sandbox/receipt") => {
                let signature = parts
                    .headers
                    .get("tee-evidence-sig")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let answer = self
                    .evidence_read(path, signature.as_deref(), &bytes, &connection)
                    .await;
                drop(reservation);
                return answer.unwrap_or_else(error_response);
            }
            _ => return error_response(SellerError::malformed()),
        }
        let header = |name: &str| -> Result<String, SellerError> {
            let mut values = parts.headers.get_all(name).iter();
            let value = values.next().ok_or_else(SellerError::malformed)?;
            if values.next().is_some() {
                return Err(SellerError::malformed());
            }
            value
                .to_str()
                .map(str::to_owned)
                .map_err(|_| SellerError::malformed())
        };
        let incoming = (move || {
            Ok::<_, SellerError>(BuyerRequest {
                deal: header("tee-deal")?,
                n: header("tee-request")?,
                sig: header("tee-sig")?,
                // The reserved body is held once, not copied.
                body: bytes,
            })
        })();
        let incoming = match incoming {
            Ok(request) => request,
            Err(e) => return error_response(e),
        };
        let address = match decode_hex::<64>(&incoming.deal) {
            Ok(address) => address,
            Err(e) => return error_response(e),
        };
        if !self.seller.knows_handover(&address) {
            let Ok(Ok(update)) =
                tokio::time::timeout_at(head_deadline, self.chain.lookup_deal(address)).await
            else {
                return error_response(SellerError::not_ready());
            };
            // P10, G8: only the background view reads and installs balances.
            if let Err(error) =
                self.seller
                    .apply_read(update.block_time_ms, update.events, &*self.clock)
            {
                return error_response(error);
            }
        }
        // X6: a protected request names a qualification made for this deal
        // on this connection, and the pair's current protected facts.
        let protected = match parts.headers.get("tee-qualification") {
            None if self.seller.deal_protected_profile(&address).is_some() => {
                return error_response(SellerError::not_ready());
            }
            None => None,
            Some(value) => match self.protected_headers(value, &address, &connection) {
                Ok(headers) => Some(headers),
                Err(e) => return error_response(e),
            },
        };
        // P13, P18: the admission takes no lock shared by other deals.
        let admission = self.seller.admit(incoming, self.now(), self.mono());
        let admission = match admission {
            Ok(admission) => admission,
            Err(e) => return error_response(e),
        };
        let deadline = Instant::now() + Duration::from_secs(600);
        bounds.begin(deadline);
        let (head, answer) = oneshot::channel();
        let runtime = self.clone();
        // Ownership transfers before the first miner await. A connection drop
        // while waiting for headers cannot cancel an already admitted request.
        tokio::spawn(async move {
            let response = runtime
                .start_inference(admission, deadline, protected)
                .await;
            // The body went to the miner with the request's head.
            drop(reservation);
            let _ = head.send(response);
        });
        answer
            .await
            .unwrap_or_else(|_| error_response(SellerError::not_ready()))
    }

    /// T §10.6: holds one buyer socket, from accept and before its TLS
    /// handshake, within `slots.connections` until the returned value is
    /// dropped at its close; `None` without room.
    fn hold_buyer(&self) -> Option<BuyerConnection> {
        let budget = self.seller.connection_budget().min(buyer_descriptors(
            descriptor_limit(),
            self.descriptors_at_serve.load(Ordering::SeqCst),
        ));
        self.buyers
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |held| {
                held.checked_add(1).filter(|total| *total <= budget)
            })
            .ok()?;
        Some(BuyerConnection(self.buyers.clone()))
    }

    /// T §10.6: reserves the buffer of `request`'s body, its declared length
    /// or else the P9 bound, within `body_budget`; `None` without room.
    fn reserve_body(&self, request: &Request<Incoming>) -> Option<BodyReservation> {
        let bytes = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<usize>().ok())
            .map_or(REQUEST_BODY, |length| length.min(REQUEST_BODY));
        let budget = self.seller.body_budget();
        self.seller
            .bodies
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(bytes).filter(|total| *total <= budget)
            })
            .ok()?;
        Some(BodyReservation {
            bytes,
            bodies: self.seller.bodies.clone(),
        })
    }

    async fn start_inference(
        self: Arc<Self>,
        mut admission: Admission,
        deadline: Instant,
        protected: Option<([u8; 32], [u8; 32])>,
    ) -> Response<Body> {
        // Admission already debited the local slot estimate. Withdraw in the
        // background even while the miner is waiting for provider headers.
        self.wake.notify_one();
        let delivery_guard = protected.map(|(hash, _)| {
            let runtime = self.clone();
            let deal = admission.deal;
            let provider = admission.profile.clone();
            let model = admission.model.clone();
            move || runtime.qualification_current(&hash, &deal, &provider, &model)
        });
        if delivery_guard.as_ref().is_some_and(|current| !current()) {
            self.seller.head_answered(&admission.profile);
            self.seller.refused_before_admission(&admission);
            return error_response(SellerError::not_ready());
        }
        let upstream = self
            .miner
            .post("http://miner/v1/infer")
            .query(&[
                ("profile", admission.profile.clone()),
                ("model", admission.model.clone()),
                ("context", hex::encode(admission.context)),
                ("stream", admission.stream.to_string()),
            ])
            .header(http::header::CONTENT_TYPE, "application/json");
        // X6: the private headers of a protected request.
        let upstream = match &protected {
            None => upstream,
            Some((qualification, _)) => upstream
                .header("tee-qualification", hex::encode(qualification))
                .header("tee-native-request", admission.n.to_string()),
        };
        let protected = protected.map(|(_, buyer)| buyer);
        let upstream = upstream.body(std::mem::take(&mut admission.body)).send();
        // The miner answers within its request limit (T section 10.6).
        let response = upstream.await;
        // P8: a status read that begins from now on counts this request.
        self.seller.head_answered(&admission.profile);
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                // M P10: a request that never reached the miner has no
                // attempt, so its money is released locally before replying,
                // independently of chain recovery. A reply lost after the
                // request was sent is an unknown outcome: the claim stays.
                if error.is_connect() {
                    let _ = self.seller.finish(&admission, None, false, None);
                }
                let control = self.clone();
                tokio::spawn(async move {
                    let _ = control.refresh_status().await;
                    control.wake.notify_one();
                });
                return error_response(SellerError::not_ready());
            }
        };
        let control = self.clone();
        // The miner has handled admission before returning headers, so this
        // P8 snapshot observes slot acquisition without delaying buyer delivery.
        tokio::spawn(async move {
            if control.refresh_status().await.is_ok() {
                control.wake.notify_one();
            }
        });
        let status = response.status();
        let request_id = response
            .headers()
            .get("miner-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // M P14: an error answer of an admitted attempt is held until it is
        // complete, so a refusal reaches the buyer with its certificate.
        let held = status != http::StatusCode::OK && request_id.is_some();
        let mut builder = Response::builder().status(status);
        for name in ["content-type", "miner-request-id"] {
            if let Some(value) = response.headers().get(name) {
                builder = builder.header(name, value.clone());
            }
        }
        // T §10.6, step 7: a held answer keeps the miner's `Content-Type`
        // unless its body is rewritten into the T §8.2 error body.
        let (rewrite, rewritten) = oneshot::channel::<bool>();
        let (sender, receiver) = mpsc::unbounded_channel::<
            Result<(Bytes, tokio::sync::OwnedSemaphorePermit), std::io::Error>,
        >();
        let delivery_capacity = Arc::new(Semaphore::new(4 * 1024 * 1024));
        let delivery = Arc::new(Notify::new());
        let delivered = delivery.clone();
        let body_signal = delivery.clone();
        let runtime = self.clone();
        tokio::spawn(async move {
            let mut stream = response.bytes_stream();
            let mut direct = Vec::new();
            let mut buyer_live = true;
            let mut ended = false;
            loop {
                let next = tokio::time::timeout_at(deadline, stream.next()).await;
                match next {
                    Ok(Some(Ok(bytes))) => {
                        let room = direct.len().saturating_add(bytes.len()) <= 4 * 1024 * 1024;
                        if (request_id.is_none() || held) && room {
                            direct.extend_from_slice(&bytes);
                        }
                        if held && !room && buyer_live {
                            let _ = sender.send(Err(std::io::Error::other(
                                "buyer delivery buffer exceeded its bound",
                            )));
                            buyer_live = false;
                        }
                        if buyer_live && !held {
                            match u32::try_from(bytes.len()).ok().and_then(|length| {
                                delivery_capacity
                                    .clone()
                                    .try_acquire_many_owned(length)
                                    .ok()
                            }) {
                                Some(permit) => {
                                    if sender.send(Ok((bytes, permit))).is_err() {
                                        buyer_live = false;
                                    }
                                }
                                None => {
                                    let _ = sender.send(Err(std::io::Error::other(
                                        "buyer delivery buffer exceeded its bound",
                                    )));
                                    buyer_live = false;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        ended = true;
                        break;
                    }
                    _ => {
                        let _ = sender.send(Err(std::io::Error::other(
                            "miner response did not finish within its bounds",
                        )));
                        break;
                    }
                }
            }
            // M P14, T §8.2: a provider's error answer of an admitted attempt
            // (T §10.6, step 7) reaches the buyer with the refusal certificate
            // of its receipt; an answer that carries its certificate already,
            // such as the miner's own `422`, `502` or `504`, goes unchanged.
            let mut early = None;
            let mut json_body = false;
            if let Some(id) = request_id.as_ref().filter(|_| held && ended && buyer_live) {
                // Provider JSON is untrusted: the presence of a certificate field
                // does not establish a miner refusal for this admission.
                let carried = strict_json(&direct).is_ok_and(|v| {
                    v["error"]["metadata"]
                        .get("certificate")
                        .is_some_and(|cert| {
                            matches!(
                                runtime.seller.certificate_status(&admission, cert),
                                Ok(3..=5)
                            )
                        })
                });
                if !carried {
                    // M P14 and T §10.6: open the original refusal before
                    // delivery. Retry a broken local read without waiting for
                    // the event view, within the existing request deadline.
                    let read = tokio::time::timeout_at(deadline, async {
                        let read = runtime.receipt(&admission, id, protected.is_some()).await;
                        if read.as_ref().is_err_and(|error| error.status == 503) {
                            runtime.receipt(&admission, id, protected.is_some()).await
                        } else {
                            read
                        }
                    })
                    .await
                    .unwrap_or_else(|_| Err(SellerError::not_ready()));
                    let certificate = match &read {
                        Ok((Some(certificate), false, _))
                            if matches!(
                                runtime.seller.certificate_status(&admission, certificate),
                                Ok(3..=5)
                            ) =>
                        {
                            Some(certificate)
                        }
                        _ => None,
                    };
                    if let Some(certificate) = certificate {
                        // T §11.2, rule 2: `raw` (§8.2) is cut to 1 KiB, so the
                        // body with its certificate fits the delivery buffer (§17).
                        let raw = String::from_utf8_lossy(&direct);
                        let raw = &raw[..raw.floor_char_boundary(1024)];
                        direct = serde_json::to_vec(&json!({"error":{"code":"provider_error",
                            "message":"the provider refused the request",
                            "metadata":{"provider_code":status.as_u16(),
                                "raw":raw,
                                "certificate":certificate}}}))
                        .expect("serializable refusal");
                        json_body = true;
                        early = Some(read);
                    } else {
                        // An admitted refusal without its valid certificate
                        // is not a complete P14 answer. Fail the transport,
                        // not a receipt-free 503; reconcile the original
                        // receipt below, independently of buyer delivery.
                        let _ = sender.send(Err(std::io::Error::other(
                            "admitted refusal certificate unavailable",
                        )));
                        buyer_live = false;
                    }
                }
                if buyer_live {
                    let length = u32::try_from(direct.len()).ok();
                    match length
                        .and_then(|n| delivery_capacity.clone().try_acquire_many_owned(n).ok())
                    {
                        Some(permit) => {
                            if sender
                                .send(Ok((Bytes::from(std::mem::take(&mut direct)), permit)))
                                .is_err()
                            {
                                buyer_live = false;
                            }
                        }
                        None => {
                            let _ = sender.send(Err(std::io::Error::other(
                                "buyer delivery buffer exceeded its bound",
                            )));
                            buyer_live = false;
                        }
                    }
                }
            }
            let _ = rewrite.send(json_body);
            drop(sender);
            // The body wrapper signals on its final poll or drop, so no wallet
            // invoice can be sent while an answer remains queued for a buyer.
            if buyer_live
                && tokio::time::timeout_at(deadline, delivered.notified())
                    .await
                    .is_ok()
                && ended
            {
                // T section 10.6: the answer is fully delivered, so the
                // request no longer runs and its slot is free for the next
                // request of the deal; its receipt and money follow below.
                runtime.seller.delivered(&admission);
            }
            let result = if let Some(read) = early {
                read
            } else if let Some(id) = &request_id {
                runtime
                    .receipt_read(&admission, id, protected.is_some())
                    .await
            } else {
                let certificate = strict_json(&direct)
                    .ok()
                    .and_then(|v| v["error"]["metadata"].get("certificate").cloned());
                Ok((certificate, false, None))
            };
            // M P14/P10: an admitted refusal without its original valid
            // refusal certificate cannot resolve financial exposure.
            let result = result.and_then(|(certificate, certified, receipt)| {
                if held
                    && (certified
                        || !certificate.as_ref().is_some_and(|cert| {
                            matches!(
                                runtime.seller.certificate_status(&admission, cert),
                                Ok(3..=5)
                            )
                        }))
                {
                    return Err(SellerError::malformed());
                }
                Ok((certificate, certified, receipt))
            });
            // M P10: a receipt that cannot be read is an unknown outcome.
            let known = result.is_ok();
            let (certificate, certified, receipt) = result.unwrap_or((None, false, None));
            let refused = request_id.is_none()
                && status == http::StatusCode::SERVICE_UNAVAILABLE
                && strict_json(&direct).is_ok_and(|v| v["error"]["code"] == "not_ready");
            if certificate.is_none() && refused {
                // M P10, T §10.6 step 2: the receipt-free `503 not_ready`.
                runtime.seller.refused_before_admission(&admission);
            } else if certificate.is_none() && !known {
                // M P10: a missing reply is not evidence of non-execution, so
                // the claim, its exposure and its receipt stay.
            } else if certificate.is_none() && protected.is_none() {
                let _ = runtime.seller.finish(&admission, None, false, None);
                // T section 10.7: a receipt without a certificate keeps nothing.
                if let Some(id) = request_id {
                    let _ = runtime
                        .miner
                        .delete(format!("http://miner/v1/receipts/{id}"))
                        .send()
                        .await;
                }
            } else {
                runtime
                    .completions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(Completion {
                        admission,
                        certificate,
                        certified,
                        receipt,
                        request_id,
                        protected,
                    });
            }
            let _ = runtime.refresh_status().await;
            runtime.wake.notify_one();
        });
        let stream = futures_util::stream::unfold(
            (receiver, delivery_guard),
            |(mut receiver, current)| async move {
                let value = receiver.recv().await?;
                if current.as_ref().is_some_and(|current| !current()) {
                    return None;
                }
                Some((value.map(|(bytes, _permit)| bytes), (receiver, current)))
            },
        );
        let body = Body::from_stream(DeliveryStream {
            stream: Box::pin(stream),
            finished: body_signal,
        });
        if held && rewritten.await == Ok(true) {
            if let Some(headers) = builder.headers_mut() {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
            }
        }
        builder
            .body(body)
            .unwrap_or_else(|_| error_response(SellerError::not_ready()))
    }

    /// X6, X6.1: the endpoint and model's protected facts; unknown refuses
    /// new protected work.
    fn protected_facts(
        &self,
        deal: &[u8; 64],
        provider: &str,
        model: &str,
    ) -> Option<evidence::ProtectedFacts> {
        if let Some(profile) = release_profile(provider, model) {
            let tee_profile_sha256 = profile.profile.sha256();
            if self.seller.deal_protected_profile(deal) != Some(tee_profile_sha256) {
                return None;
            }
            let (time, registration_sha256) =
                self.seller.protected_authority(self.now(), self.mono())?;
            return Some(evidence::ProtectedFacts {
                tee_profile_sha256,
                network: self.chain.network_id()?,
                registration_sha256,
                authority: evidence::Authority::Current { profile, time },
            });
        }
        #[cfg(test)]
        if let Some((network, registration_sha256, tee_profile_sha256)) = *self
            .test_identities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            if self
                .seller
                .deal_protected_profile(deal)
                .is_some_and(|profile| profile != tee_profile_sha256)
            {
                return None;
            }
            return Some(evidence::ProtectedFacts {
                tee_profile_sha256,
                network,
                registration_sha256,
                authority: evidence::Authority::Fixture,
            });
        }
        None
    }

    /// X6: the private headers of a protected request: the qualification it
    /// names was made for `deal` on this connection, and the pair's current
    /// protected facts are known.
    fn protected_headers(
        &self,
        value: &http::HeaderValue,
        deal: &[u8; 64],
        connection: &Connection,
    ) -> Result<([u8; 32], [u8; 32]), SellerError> {
        let text = value.to_str().map_err(|_| SellerError::malformed())?;
        if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(SellerError::malformed());
        }
        let hash = decode_hex::<32>(text)?;
        let binding = connection
            .binding(deal)
            .ok_or_else(SellerError::malformed)?;
        if !self.qualifications.matches(&hash, deal, &binding) {
            return Err(SellerError::malformed());
        }
        let (buyer, _, provider, model) = self
            .seller
            .deal_parties(deal)
            .ok_or_else(SellerError::not_ready)?;
        if !self.qualification_current(&hash, deal, &provider, &model) {
            return Err(SellerError::not_ready());
        }
        Ok((hash, buyer))
    }

    fn qualification_current(
        &self,
        hash: &[u8; 32],
        deal: &[u8; 64],
        provider: &str,
        model: &str,
    ) -> bool {
        self.protected_facts(deal, provider, model)
            .is_some_and(|facts| self.qualifications.current(hash, &facts))
    }

    /// X6, X6.2: `POST /v1/sandbox/qualify` and `POST /v1/sandbox/receipt`;
    /// the `Tee-Evidence-Sig` is verified before any lookup, forwarding or
    /// disclosure.
    async fn evidence_read(
        &self,
        path: &str,
        signature: Option<&str>,
        body: &[u8],
        connection: &Connection,
    ) -> Result<Response<Body>, SellerError> {
        let unauthorized = || SellerError::new(401, "bad_signature");
        let deal = match path {
            "/v1/sandbox/qualify" => evidence::qualify_request(body).map(|request| request.deal),
            _ => evidence::receipt_request(body).map(|request| request.deal),
        }
        .ok_or_else(SellerError::malformed)?;
        let parties = self.seller.deal_parties(&deal);
        // X6.2: an outstanding protected receipt keeps the proved C2 buyer
        // key of its deal after the stream ends, for its read and matching
        // acknowledgement only.
        let kept = match (&parties, path) {
            (None, "/v1/sandbox/receipt") => {
                let n = evidence::receipt_request(body).map(|request| request.n);
                let receipts = self.dispatch.lock().await;
                n.and_then(|n| receipts.get(&(deal, n))?.protected)
            }
            _ => None,
        };
        let buyer = parties
            .as_ref()
            .map(|parties| parties.0)
            .or(kept)
            .ok_or_else(|| SellerError::new(401, "unknown_deal"))?;
        evidence::verify(
            connection,
            signature.ok_or_else(unauthorized)?,
            &buyer,
            &deal,
            &self.seller.identities.tls_spki_sha256,
            path,
            body,
        )?;
        let json = |status: u16, body: Vec<u8>| {
            Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .map_err(|_| SellerError::not_ready())
        };
        if path == "/v1/sandbox/qualify" {
            let request = evidence::qualify_request(body).ok_or_else(SellerError::malformed)?;
            let (_, book, provider, model) = parties.ok_or_else(unauthorized)?;
            if request.book != book || request.provider != provider || request.model != model {
                return Err(SellerError::malformed());
            }
            let facts = self
                .protected_facts(&deal, &provider, &model)
                .ok_or_else(SellerError::not_ready)?;
            let binding = connection
                .binding(&deal)
                .ok_or_else(SellerError::malformed)?;
            // X6: a qualification challenge is used once.
            if !self.qualifications.claim(deal, request.challenge) {
                return Err(SellerError::malformed());
            }
            let identities = &self.seller.identities;
            let input = json!({
                "request": request.value,
                "profile": provider,
                "network": hex::encode(facts.network),
                "seller_wallet": hex::encode(identities.wallet_address),
                "registration_sha256": hex::encode(facts.registration_sha256),
                "seller_tls_spki_sha256": hex::encode(identities.tls_spki_sha256),
                "seller_connection_sha256": hex::encode(binding),
                "tee_profile_sha256": hex::encode(facts.tee_profile_sha256),
            });
            let response = self
                .miner
                .post("http://miner/v1/sandbox/qualify")
                .json(&input)
                .send()
                .await
                .map_err(|_| SellerError::not_ready())?;
            let status = response.status().as_u16();
            let answer = bounded_tool_reply(response, facts.authority.package_limit()).await?;
            if status == 200 {
                let current = self
                    .protected_facts(&deal, &provider, &model)
                    .ok_or_else(SellerError::not_ready)?;
                let (hash, valid_until) = evidence::appraise_qualification(
                    &answer, &request, &current, identities, &binding,
                )?;
                self.qualifications
                    .insert(hash, deal, binding, &current, valid_until);
            }
            return json(status, answer);
        }
        let request = evidence::receipt_request(body).ok_or_else(SellerError::malformed)?;
        let id = self
            .dispatch
            .lock()
            .await
            .get(&(deal, request.n))
            .filter(|pending| pending.protected.is_some())
            .map(|pending| (pending.id.clone(), pending.acked))
            .ok_or_else(SellerError::not_ready)?;
        let (id, acked) = id;
        if id.is_empty() {
            // X6.2: released evidence; only an identical acknowledgement
            // is answered.
            return match request.ack_sha256 {
                Some(ack) if Some(ack) == acked => json(200, b"{}".to_vec()),
                Some(_) => Err(SellerError::malformed()),
                None => Err(SellerError::not_ready()),
            };
        }
        let response = self
            .miner
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if !response.status().is_success() {
            return Err(SellerError::not_ready());
        }
        let handoff =
            bounded_tool_reply(response, sandbox_records::protected::PACKAGE_BOUND).await?;
        let Some(Handoff::Complete { package, .. }) = evidence::handoff(&handoff) else {
            // X6.2: incomplete evidence is never served as proof.
            return Err(SellerError::not_ready());
        };
        let Some(ack) = request.ack_sha256 else {
            return json(200, package);
        };
        if <[u8; 32]>::from(Sha256::digest(&package)) != ack {
            return Err(SellerError::malformed());
        }
        if let Some(pending) = self.dispatch.lock().await.get_mut(&(deal, request.n)) {
            pending.acked = Some(ack);
        }
        json(200, b"{}".to_vec())
    }

    /// Delivery may have used its entire deadline. The miner owns the
    /// independent drain/parser deadline and answers the receipt when the
    /// request ends (T section 10.7). A read that ends without a complete
    /// answer is repeated at the next read of the event view (P10); the miner
    /// keeps the receipt until then.
    async fn receipt_read(
        &self,
        admission: &Admission,
        id: &str,
        protected: bool,
    ) -> Result<(Option<Value>, bool, Option<Value>), SellerError> {
        loop {
            match self.receipt(admission, id, protected).await {
                Err(e) if e.status == 503 => self.chain_read.notified().await,
                read => break read,
            }
        }
    }

    async fn receipt(
        &self,
        admission: &Admission,
        id: &str,
        protected: bool,
    ) -> Result<(Option<Value>, bool, Option<Value>), SellerError> {
        decode_hex::<16>(id)?;
        let response = self
            .miner
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if !response.status().is_success() {
            // M P10, T section 10.7: no receipt is no evidence that the
            // admitted request did not run; its outcome stays unknown.
            return Err(SellerError::new(response.status().as_u16(), "no_receipt"));
        }
        let body = if protected {
            Bytes::from(
                bounded_tool_reply(response, sandbox_records::protected::PACKAGE_BOUND).await?,
            )
        } else {
            response
                .bytes()
                .await
                .map_err(|_| SellerError::not_ready())?
        };
        // X6: a protected handoff carries the exact native envelope; P11 and
        // P12 use it whether the protected evidence is complete or not.
        let envelope = match evidence::handoff(&body).ok_or_else(SellerError::malformed)? {
            Handoff::Ordinary => strict_json(&body)?,
            Handoff::Complete { envelope, .. } | Handoff::Incomplete { envelope } => envelope,
        };
        let payload = STANDARD
            .decode(
                envelope["payload"]
                    .as_str()
                    .ok_or_else(SellerError::malformed)?,
            )
            .map_err(|_| SellerError::malformed())?;
        let sig = Signature::from_bytes(&decode_hex::<64>(
            envelope["sig"]
                .as_str()
                .ok_or_else(SellerError::malformed)?,
        )?);
        let key = self.seller.identities.miner;
        let mut digest = Sha256::new();
        digest.update(b"tee-miner/v1/receipt\0");
        digest.update(&payload);
        VerifyingKey::from_bytes(&key)
            .map_err(|_| SellerError::malformed())?
            .verify_strict(&digest.finalize(), &sig)
            .map_err(|_| SellerError::malformed())?;
        let receipt = strict_json(&payload)?;
        if receipt["signer"] != hex::encode(key)
            || receipt["request_id"] != id
            || receipt["tool"] != "seller"
            || receipt["context"] != hex::encode(admission.context)
            || receipt["model"] != admission.model
            || receipt["profile"] != admission.profile
        {
            return Err(SellerError::malformed());
        }
        Ok((
            receipt.get("certificate").filter(|v| !v.is_null()).cloned(),
            receipt["certified"] == true,
            Some(envelope),
        ))
    }
}

/// Replayed events keep their `id` and are applied once, so the start keeps
/// each of them once while it waits, in the order read; `ids` are those kept.
/// T §15: the WASM of a `seller/policy` opening
/// `{"code_hash":"<hex32>","wasm":"<base64>"}` whose BLAKE3 is its code hash.
fn policy_wasm(bytes: &[u8]) -> Option<Vec<u8>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Opening {
        code_hash: String,
        wasm: String,
    }
    let opening: Opening = serde_json::from_slice(bytes).ok()?;
    let wasm = STANDARD.decode(opening.wasm).ok()?;
    let code_hash = decode_hex::<32>(&opening.code_hash).ok()?;
    (code_hash == *blake3::hash(&wasm).as_bytes()).then_some(wasm)
}

fn keep_once(events: &mut Vec<Event>, ids: &mut HashSet<Vec<u8>>, update: Vec<Event>) {
    for event in update {
        if ids.insert(event.id.clone()) {
            events.push(event);
        }
    }
}

/// X6.2: collect the complete encoded tool reply within the profile's bound.
async fn bounded_tool_reply(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, SellerError> {
    let limit = limit.min(sandbox_records::protected::PACKAGE_BOUND);
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(SellerError::not_ready());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| SellerError::not_ready())?
    {
        if chunk.len() > limit - body.len() {
            return Err(SellerError::not_ready());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// One read of the P17 view: applies the events it needs and, when
/// its tick asks for a body of T §10.13, sends it. Returns the read and the
/// delivered body once the miner accepted one.
async fn admitted_step(
    view: &Shared,
    chain: &dyn Chain,
    miner: &reqwest::Client,
    clock: &dyn GuestClock,
    events: &mut Vec<Event>,
    ids: &mut HashSet<Vec<u8>>,
    pause: &mut u64,
) -> Option<(u64, Value)> {
    let Ok(update) = chain.next_events().await else {
        tokio::time::sleep(failed_read_pause(pause, view, clock)).await;
        return None;
    };
    *pause = 0;
    let read = update.block_time_ms;
    let needed = update.events.iter().filter(|event| {
        matches!(
            event.name.as_str(),
            "tee.release.admitted"
                | "tee.release.added"
                | "tee.policy"
                | "tee.params.market"
                | "tee.registration"
                | "tee.book.created"
                | "tee.stream.deployed"
                | "tee.stream.extended"
                | "tee.stream.funded"
                | "tee.stream.ended"
                | "tee.offer.stored"
                | "tee.offer.deleted"
        )
    });
    let _ = view.apply_update(read, needed.cloned().collect(), clock);
    keep_once(events, ids, update.events);
    let (mut body, mut opening) = (None, None);
    for action in view.tick(clock.now_ms() / 1000, clock.monotonic_ms()) {
        match action {
            Action::Admitted { body: view } => body = body.or(Some(view)),
            Action::LocalOpening { body } => opening = opening.or(Some(body)),
            _ => {}
        }
    }
    let mut sent = None;
    if let Some(body) = body {
        let put = |body: &Value| miner.put("http://miner/v1/tool/admitted").json(body).send();
        let response = put(&body).await;
        // T §10.13: the local opening goes with the release view, also at a start.
        let installed = match &opening {
            Some(opening) => put(opening).await.is_ok_and(|r| r.status().is_success()),
            None => true,
        };
        if installed && response.is_ok_and(|r| r.status().is_success()) {
            sent = Some((read, body));
        } else {
            // T §10.13: a refused body is sent again at the next read of the
            // event view; that read waits for a newer block (`TEE_Market.md`
            // §7: event delivery that needs no frequent polling).
            view.admitted_failed();
        }
    }
    sent
}

/// `TEE_Market.md` §5.8: the pause after a failed read of the event view, or
/// of the chain at the start, is 1 s; each further failed read in a row makes
/// it 1 s longer until the view's lag (P10) passes the bound at which no
/// `sell` is sent (P8), and from then on it keeps that length. `pause` holds
/// the last pause in seconds; a successful read sets it to 0.
fn failed_read_pause(pause: &mut u64, view: &Shared, clock: &dyn GuestClock) -> Duration {
    if *pause == 0 || view.view_serves_new_deals(clock.monotonic_ms()) {
        *pause += 1;
    }
    Duration::from_secs(*pause)
}

/// P7: `seller` knows, and `chain` follows, the books of the current
/// `config`, if the miner has one that is valid.
async fn know_config(miner: &reqwest::Client, seller: &Shared, chain: &dyn Chain) {
    let Ok(response) = miner.get("http://miner/v1/tool/data/config").send().await else {
        return;
    };
    if !response.status().is_success() {
        return;
    }
    let Ok(bytes) = response.bytes().await else {
        return;
    };
    for book in seller.know_books(&bytes) {
        chain.follow_book(book);
    }
}
/// P1: the public key of the seller's tool data `seller/wallet`, once the
/// operator has sent it.
async fn wallet_key(miner: &reqwest::Client, chain: &dyn Chain) -> Option<[u8; 32]> {
    let response = miner
        .get("http://miner/v1/tool/data/wallet")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let wallet = Zeroizing::new(response.bytes().await.ok()?.to_vec());
    chain.wallet_public_key(&wallet).ok()
}

/// P1, T §6.1: the public key of `wallet` before the first body. `None` at a
/// start without a restored slot, where the miner answers `503 not_ready`,
/// and at a restored slot without `seller/wallet` (`404`). Any other answer
/// ends the start before a body is sent: an unknown wallet is not an absent
/// one (P17).
async fn restored_wallet(
    miner: &reqwest::Client,
    chain: &dyn Chain,
) -> Result<Option<[u8; 32]>, String> {
    let unknown = "seller wallet unknown";
    let response = miner
        .get("http://miner/v1/tool/data/wallet")
        .send()
        .await
        .map_err(|_| unknown)?;
    match response.status() {
        http::StatusCode::SERVICE_UNAVAILABLE | http::StatusCode::NOT_FOUND => return Ok(None),
        status if !status.is_success() => return Err(unknown.into()),
        _ => {}
    }
    let wallet = Zeroizing::new(response.bytes().await.map_err(|_| unknown)?.to_vec());
    chain
        .wallet_public_key(&wallet)
        .map(Some)
        .map_err(|_| unknown.into())
}

/// T §6.1: the miner's `sign` key exists once it applied a body of T §10.13.
/// T §9.1: `{"sale_capacity":null}` on the exclusive socket.
async fn sale_capacity_withdrawn(miner: &reqwest::Client) -> bool {
    miner
        .put("http://miner/v1/tool/admitted")
        .json(&json!({"sale_capacity":null}))
        .send()
        .await
        .is_ok_and(|response| response.status().is_success())
}

async fn miner_sign_key(miner: &reqwest::Client) -> Option<[u8; 32]> {
    let response = miner.get("http://miner/v1/status").send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let status = strict_json(&response.bytes().await.ok()?).ok()?;
    decode_hex::<32>(status["key_manifest"]["sign"].as_str()?).ok()
}

pub(crate) fn miner_client(miner_socket: PathBuf) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .unix_socket(miner_socket)
        .no_proxy()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "cannot construct miner Unix client".into())
}

/// T §10.12: `{"tls":"<hex32>","unsent":[…]}`, this seller program's own
/// format.
async fn put_state(
    miner: &reqwest::Client,
    tls: &TlsIdentity,
    state: &Value,
) -> Result<(), SellerError> {
    let mut body = Zeroizing::new(b"{\"tls\":\"".to_vec());
    let key = Zeroizing::new(tls.key.to_bytes());
    body.extend_from_slice(Zeroizing::new(hex::encode(key.as_slice())).as_bytes());
    body.push(b'"');
    for (name, value) in state.as_object().ok_or_else(SellerError::malformed)? {
        body.push(b',');
        serde_json::to_writer(&mut *body, name).map_err(|_| SellerError::malformed())?;
        body.push(b':');
        serde_json::to_writer(&mut *body, value).map_err(|_| SellerError::malformed())?;
    }
    body.push(b'}');
    let response = miner
        .put("http://miner/v1/tool/state")
        .body(std::mem::take(&mut *body))
        .send()
        .await
        .map_err(|_| SellerError::not_ready())?;
    if response.status().is_success() {
        Ok(())
    } else if response.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
        Err(SellerError::new(413, "too_large"))
    } else {
        Err(SellerError::not_ready())
    }
}

/// W1, P13: the next ingress nonce of a wallet after `previous` at the guest time `guest_ms`;
/// an exhausted nonce space fails closed.
pub fn wallet_nonce(previous: u64, guest_ms: u64) -> Result<u64, SellerError> {
    let next = previous.checked_add(1).ok_or_else(SellerError::not_ready)?;
    Ok(guest_ms.max(next))
}

fn error_response(error: SellerError) -> Response<Body> {
    let mut response = Response::builder()
        .status(error.status)
        .header(http::header::CONTENT_TYPE, "application/json");
    // P9: a malformed or oversized request ends its connection.
    if matches!(error.status, 400 | 413) {
        response = response.header(http::header::CONNECTION, "close");
    }
    response
        .body(Body::from(
            serde_json::to_vec(&error.body()).expect("fixed seller error"),
        ))
        .expect("fixed seller response")
}
async fn pending_response() -> Response<Body> {
    std::future::pending().await
}

struct DeliveryStream {
    stream: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>,
    finished: Arc<Notify>,
}
impl Stream for DeliveryStream {
    type Item = Result<Bytes, std::io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = self.stream.as_mut().poll_next(context);
        if matches!(next, Poll::Ready(None)) {
            self.finished.notify_one();
        }
        next
    }
}
impl Drop for DeliveryStream {
    fn drop(&mut self) {
        self.finished.notify_one();
    }
}

/// P9: where a buyer connection is between and within its requests.
#[derive(Clone, Copy)]
enum Phase {
    /// No request since this time; the connection closes 10 s later.
    Idle(Instant),
    /// A request head started and must end by this time.
    Head(Instant),
    /// The head ended; the handler bounds the body.
    Request,
    /// The response must end by this time.
    Response(Instant),
    /// The response body ended; its bytes are still being written, under the
    /// response's bounds. The idle time starts once they are written.
    Ended(Instant),
}
struct ConnectionBounds {
    phase: watch::Sender<Phase>,
}
impl ConnectionBounds {
    fn new() -> Self {
        Self {
            phase: watch::channel(Phase::Idle(Instant::now())).0,
        }
    }
    /// The first request byte after an idle time starts a head.
    fn read(&self) {
        self.phase.send_if_modified(|phase| match phase {
            Phase::Idle(_) => {
                *phase = Phase::Head(Instant::now() + Duration::from_secs(30));
                true
            }
            _ => false,
        });
    }
    /// Returns the head's deadline; a head already buffered when the previous
    /// response ended has its 30 s from now.
    fn head_ended(&self) -> Instant {
        match self.phase.send_replace(Phase::Request) {
            Phase::Head(deadline) => deadline,
            _ => Instant::now() + Duration::from_secs(30),
        }
    }
    fn begin(&self, deadline: Instant) {
        self.phase.send_if_modified(|phase| match phase {
            Phase::Response(_) => false,
            _ => {
                *phase = Phase::Response(deadline);
                true
            }
        });
    }
    async fn expired(&self) {
        let mut phases = self.phase.subscribe();
        loop {
            let until = match *phases.borrow_and_update() {
                Phase::Idle(since) => Some(since + Duration::from_secs(10)),
                Phase::Head(deadline) | Phase::Response(deadline) | Phase::Ended(deadline) => {
                    Some(deadline)
                }
                Phase::Request => None,
            };
            tokio::select! {
                _ = tokio::time::sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => return,
                changed = phases.changed() => if changed.is_err() { return; },
            }
        }
    }
}
/// A response body that marks the response ended when it is done.
struct Ending {
    body: Body,
    bounds: Arc<ConnectionBounds>,
}
impl hyper::body::Body for Ending {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
impl Drop for Ending {
    fn drop(&mut self) {
        self.bounds.phase.send_if_modified(|phase| match *phase {
            Phase::Response(deadline) => {
                *phase = Phase::Ended(deadline);
                true
            }
            _ => false,
        });
    }
}
struct ProgressIo<S> {
    stream: S,
    bounds: Arc<ConnectionBounds>,
}
impl<S: AsyncRead + Unpin> AsyncRead for ProgressIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        if buffer.filled().len() > before {
            self.bounds.read();
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(context);
        // hyper flushes the stream after writing out its buffer; an ended
        // response is then written and the connection's idle time starts.
        if matches!(result, Poll::Ready(Ok(()))) {
            self.bounds.phase.send_if_modified(|phase| match phase {
                Phase::Ended(_) => {
                    *phase = Phase::Idle(Instant::now());
                    true
                }
                _ => false,
            });
        }
        result
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// P9: after an accept error of that connection only, the next accept follows
/// at once; after one for want of a descriptor, buffer or memory, it follows
/// the end of an open connection.
async fn after_accept_error(error: &std::io::Error, connections: &mut JoinSet<()>) {
    let resource = matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    );
    if !resource {
        // ECONNABORTED, ECONNRESET, EPROTO, EPERM, EINTR and the like.
        return;
    }
    if connections.join_next().await.is_none() {
        // No open connection whose end frees the resource: awaiting the
        // owner's value (with the four-second question).
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// T §10.6: the reserved buffer of one buyer request body, released when the
/// body is no longer held.
struct BodyReservation {
    bytes: usize,
    bodies: Arc<AtomicUsize>,
}
impl Drop for BodyReservation {
    fn drop(&mut self) {
        self.bodies.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

/// T §10.6: one held buyer connection, released when it closes.
/// T §10.6, §18.8: the buyer sockets that this process's own descriptor limit
/// leaves room for. Each held buyer socket may need a second descriptor, the
/// connection of its request to the miner, so a buyer socket is held only
/// while both fit beside the descriptors held when serving began. Otherwise
/// buyer sockets can take every descriptor, and the admitted requests of held
/// connections cannot reach the miner.
fn buyer_descriptors(limit: usize, at_serve: usize) -> usize {
    limit.saturating_sub(at_serve) / 2
}
/// The soft descriptor limit of this process; unlimited if unknown.
fn descriptor_limit() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes only the given `rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return usize::MAX;
    }
    usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
}
/// The descriptors this process holds now; 0 if unknown.
fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

struct BuyerConnection(Arc<AtomicUsize>);
impl Drop for BuyerConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts the next buyer connection (P9) with Nagle's algorithm off, so each
/// event of a streamed response leaves when it is written instead of waiting
/// for the buyer's acknowledgement of the previous one. A socket that refuses
/// the option is served as it is.
async fn accept_buyer(listener: &TcpListener) -> std::io::Result<TcpStream> {
    let (stream, _) = listener.accept().await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[cfg(test)]
#[tokio::test]
async fn a_buyer_connection_is_accepted_with_nagle_off() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted, buyer) = tokio::join!(accept_buyer(&listener), TcpStream::connect(address));
    buyer.unwrap();
    assert!(accepted.unwrap().nodelay().unwrap());
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn an_accept_error_waits_only_for_a_resource_and_then_for_a_connection_to_end() {
    let (end, ended) = tokio::sync::oneshot::channel::<()>();
    let mut connections = JoinSet::new();
    connections.spawn(async move {
        let _ = ended.await;
    });
    for code in [
        libc::ECONNABORTED,
        libc::ECONNRESET,
        libc::EPROTO,
        libc::EPERM,
        libc::EINTR,
    ] {
        let started = Instant::now();
        after_accept_error(&std::io::Error::from_raw_os_error(code), &mut connections).await;
        assert_eq!(Instant::now(), started, "a per-connection error waited");
    }
    assert_eq!(connections.len(), 1);
    let error = std::io::Error::from_raw_os_error(libc::EMFILE);
    let mut wait = Box::pin(after_accept_error(&error, &mut connections));
    assert!(
        tokio::time::timeout(Duration::from_secs(3600), wait.as_mut())
            .await
            .is_err(),
        "a resource error did not wait for a connection to end"
    );
    end.send(()).unwrap();
    wait.await;
    assert!(connections.is_empty());
}

#[cfg(test)]
#[test]
fn the_start_keeps_a_replayed_event_once() {
    let event = |id: u8| Event {
        id: vec![id],
        source: [0; 64],
        name: "other.event".into(),
        data: Value::Null,
        block_time: 1,
    };
    let (mut events, mut ids) = (Vec::new(), HashSet::new());
    for _ in 0..100 {
        keep_once(&mut events, &mut ids, vec![event(1), event(2)]);
    }
    keep_once(&mut events, &mut ids, vec![event(2), event(3)]);
    let kept: Vec<_> = events.iter().map(|e| e.id[0]).collect();
    assert_eq!(kept, [1, 2, 3]);
    // The kept ids are in the set, so a repeat is found there, not by a scan
    // of the list.
    assert_eq!(ids, events.iter().map(|e| e.id.clone()).collect());
    // A replaying chain gives its whole history at every read.
    let history: Vec<_> = (0..100_000u32)
        .map(|n| Event {
            id: n.to_be_bytes().to_vec(),
            ..event(0)
        })
        .collect();
    let started = std::time::Instant::now();
    for _ in 0..2 {
        keep_once(&mut events, &mut ids, history.clone());
    }
    assert_eq!(events.len(), 3 + 100_000);
    eprintln!(
        "keep_once: two reads of 100000 events in {:?}",
        started.elapsed()
    );
}

/// T §10.6, §18.8: under a descriptor limit the seller holds buyer sockets
/// only while each can still open its request's connection to the miner, so
/// buyer sockets never take the descriptors that admitted work needs.
#[cfg(test)]
#[test]
fn buyer_sockets_leave_a_descriptor_for_each_request_to_the_miner() {
    assert_eq!(buyer_descriptors(256, 20), 118);
    assert_eq!(buyer_descriptors(256, 255), 0);
    assert_eq!(buyer_descriptors(20, 256), 0);
    for at_serve in [0, 20, 100, 255] {
        assert!(at_serve + 2 * buyer_descriptors(256, at_serve) <= 256);
    }
    assert!(open_descriptors() > 0);
    assert!(descriptor_limit() >= open_descriptors());
}
