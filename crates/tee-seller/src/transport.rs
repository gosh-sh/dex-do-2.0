use crate::{
    calls::offer_request,
    client_key::Known,
    evidence::{self, Handoff},
    mining,
    sandbox::Rent,
    state::{decode_hex, provider_digest, strict_json, BookStep, Shared, REQUEST_BODY, UNPAID},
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
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::Infallible,
    fmt,
    net::Ipv4Addr,
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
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
    task::{AbortHandle, JoinSet},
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

/// An initialized account's code, native balances and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeAccount {
    /// The hash of the code that the account runs.
    pub code: [u8; 32],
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
    /// W7: actual Boosts rent and liabilities, when supported by the adapter.
    async fn working_balance(&self) -> Result<Option<String>, String> {
        Ok(None)
    }

    /// K1, W1: read both the stable ID and current signing authority from one account.
    async fn wallet_binding(
        &self,
        address: [u8; 64],
    ) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        use tee_market_api::{wallet_account::WalletAccount, Decode};
        let native = self
            .native_account(address)
            .await?
            .ok_or("seller Wallet not initialized")?;
        let account =
            WalletAccount::from_bytes(&native.data).map_err(|_| "invalid seller Wallet")?;
        let WalletAccount::MultisigWallet(wallet, authority) = account else {
            return Err("expected an account-owned seller Wallet".into());
        };
        if self.wallet_address(&wallet.key) != Some(address) {
            return Err("seller Wallet identity mismatch".into());
        }
        Ok((
            wallet.key,
            (authority.operational_key != [0; 32]).then_some(authority.operational_key),
        ))
    }
    /// K1, W3: the address of the wallet of this stable ID on this adapter's network; `None`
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
    fn book_address(&self, _model: &str, _method: u64) -> Option<[u8; 64]> {
        None
    }
    /// X1: the Wallet's native SHELL balance from the authenticated account read.
    /// None means the balance is unavailable, including for an absent account.
    async fn wallet_balance(&self, _wallet: [u8; 64]) -> Option<u128> {
        None
    }
    /// W1: confirmed funding shortage of a signed send, including wallet storage when known.
    async fn wallet_shortfall(
        &self,
        wallet: [u8; 64],
        cost: u128,
    ) -> Result<Option<(u128, u128)>, String> {
        Ok(self
            .wallet_balance(wallet)
            .await
            .filter(|held| *held < cost)
            .map(|held| (cost, held)))
    }
    /// G8: the accounts besides the Books that the seller wallet `wallet` of the key `key` owns.
    fn owned_accounts(&self, wallet: &[u8; 64], _key: &[u8; 32]) -> Vec<[u8; 64]> {
        boosts_account(self.market(), wallet).into_iter().collect()
    }
    /// The balance and recorded debt of an initialized account, none for any other account.
    async fn active_balance(&self, _address: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        Ok(None)
    }
    /// P19: whether the chain shows that the call `nonce` of `wallet` to `to` did not run and no
    /// longer can.
    async fn never_ran(&self, _wallet: &[u8; 64], _nonce: u64, _to: &[u8; 64]) -> bool {
        false
    }
    /// 3.1: wake the event reader on a send and return to idle after its effect.
    fn waiting_for_effect(&self, _waiting: bool) {}
    /// 3.1: the source advanced every cursor and suppresses old events.
    fn cursors_advanced(&self) -> bool {
        false
    }
    /// P10: how long ago the last read of the event view got its newest block.
    fn newest_block_age(&self) -> Duration {
        Duration::ZERO
    }
    /// 3.1: whether the last read of the event view lacks events that no Block Manager which
    /// answers has. They come with a later read.
    fn incomplete(&self) -> bool {
        false
    }
    /// P3, P19: recover ingress facts omitted from the initial Wallet
    /// history for the nonces of certificates restored from sealed state.
    async fn restored_calls(&self, _nonces: &[u64]) -> Result<Vec<Event>, String> {
        Ok(Vec::new())
    }
    async fn next_events(&self) -> Result<ChainUpdate, String>;
    /// Signal the start after any wait for the next block, before fetching the view.
    async fn read_view(
        &self,
        started: &mut (dyn FnMut() + Send),
        apply: &mut (dyn FnMut(ChainUpdate) + Send),
    ) -> Result<(), String> {
        started();
        apply(self.next_events().await?);
        Ok(())
    }
    /// G8, X1: the native SHELL balance of the stream account `stream` in the
    /// authenticated account read; none when unknown.
    async fn stream_balance(&self, _stream: [u8; 64]) -> Option<u128> {
        None
    }
    /// P7, P19: the money and the storage rent of the account `account` in one authenticated
    /// account read; none when unknown.
    async fn funds(&self, _account: [u8; 64]) -> Option<Funds> {
        None
    }
    /// P15: the money of a `close` of the deal `stream` at the chain time `now`, from one
    /// authenticated account read (`stream_opening::close_funding`); none when unknown.
    async fn close_funding(&self, _stream: [u8; 64], _now: u64) -> Option<u128> {
        Some(0)
    }
    /// B §2 and §5: whether an admission of this endpoint to the mining list covers a part of the
    /// idle interval, which Boosts then credits. `None` while the events of the provider cannot be
    /// read whole.
    async fn idle_boost_eligible(
        &self,
        endpoint: [u8; 32],
        from: u64,
        through: u64,
    ) -> Option<bool> {
        let Some(market) = self.market() else {
            return Some(false);
        };
        let history = mining::admissions(self, &market, &endpoint).await.ok()?;
        Some(mining::covers_part(&history, from, through))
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
    /// G6: adapters that sign wallet calls use the reserve of the checked attempt.
    async fn wallet_send_with_fuel(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
        _fuel: u128,
    ) -> Result<(), SendError> {
        self.wallet_send(wallet, nonce, call).await
    }
    /// W1: operator calls report the actual nonce, including after a
    /// definitive refusal. The network adapter waits for a new block.
    async fn operator_send_funded(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
        _fuel: u128,
    ) -> (u64, Result<(), SendError>) {
        self.operator_send(wallet, nonce, call).await
    }

    async fn operator_send(
        &self,
        wallet: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> (u64, Result<(), SendError>) {
        (nonce, self.wallet_send(wallet, nonce, call).await)
    }

    /// K4: the external message with this ingress nonce with which the wallet's owner moves `to`,
    /// the wallet itself or its Boosts, to `code`; its result comes as for `wallet_send`.
    async fn code_upgrade(
        &self,
        _wallet: &[u8],
        _nonce_ms: u64,
        _to: [u8; 64],
        _code: &tee_market_api::StreamCode,
    ) -> Result<(), SendError> {
        Err(SendError::Refused("no network node".into()))
    }
    /// P19, AVM SDK `statuses-and-errors.md`: one `network-status` read of the message
    /// `message_hash` at `node`, the node that queued it; the node's text when the message left
    /// the queue without being consumed. Any other answer decides nothing.
    async fn message_status(&self, _node: &str, _message_hash: &str) -> Option<String> {
        None
    }
    /// K4: the executable of `selected`, which the contract `verifier` runs; none while the network
    /// has not given it yet.
    async fn selected_code(
        &self,
        _verifier: [u8; 64],
        _selected: crate::network::code::Selected,
    ) -> Option<Arc<[u8]>> {
        None
    }
    /// K4: `selected_code` for a selection that a later one has replaced.
    async fn earlier_code(&self, _selected: crate::network::code::Selected) -> Option<Arc<[u8]>> {
        None
    }
    /// P7, K1: the actual native account at the K1 address of the model's book.
    async fn book_account(&self, _model: &str, _method: u64) -> Result<BookAccount, String> {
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
    /// P7, K2: the approved fixed opening funding of a Book.
    async fn book_init_funding(&self) -> Result<u128, String> {
        Err("no network node".into())
    }
    /// P7, K1, K2: the external deploy of the model's book, signed with the seller's key.
    async fn deploy_book(
        &self,
        _wallet: &[u8],
        _model: &str,
        _method: u64,
    ) -> Result<(), SendError> {
        Err(SendError::Refused("no network node".into()))
    }
}

/// P7, P19: what one authenticated account read gives of an account's money.
#[derive(Clone, Copy, Debug, Default)]
pub struct Funds {
    pub shell: u128,
    pub rent: Rent,
    /// B2: the offers' money that a Book holds; 0 in any other account.
    pub held: u128,
}
impl Funds {
    pub fn new(shell: u128, rent: Rent, data: &[u8]) -> Self {
        let book = data.strip_prefix(&[tee_market_api::ROLE_BOOK]);
        let book = book.and_then(|book| tee_market_api::book::Header::decode_control(book).ok());
        let held = book.map_or(0, |book| book.liabilities);
        Self { shell, rent, held }
    }
}

/// K1: the Boosts account of the wallet `wallet`, on a network whose packages are known.
pub(crate) fn boosts_account(
    market: Option<tee_market_api::Shared>,
    wallet: &[u8; 64],
) -> Option<[u8; 64]> {
    let wallet = tee_market_api::Address(*wallet);
    market.map(|market| tee_market_api::k1::boosts(&market, &wallet).0)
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
        let mut pause = 0;
        let bytes = loop {
            let (status, bytes) = start_answer(&miner, "http://miner/v1/tool/state").await;
            if status.is_success() {
                break bytes;
            }
            if status != http::StatusCode::NOT_FOUND {
                return Err("seller state unavailable".into());
            }
            let identity = Self::generate()?;
            let state = json!({"unsent":[]});
            match put_state(&miner, &identity, &state, 0).await {
                Ok(()) => return Ok((identity, state)),
                Err(error) if error.status == 413 => {
                    return Err("cannot keep the seller TLS key".into());
                }
                // The write may have happened: the state is read again before a new key.
                Err(_) => start_pause(&mut pause, "PUT /v1/tool/state").await,
            }
        };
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
    /// P9: only a buyer that `runtime` knows gets a connection.
    fn acceptor(&self, runtime: Arc<Runtime>) -> Result<tokio_rustls::TlsAcceptor, String> {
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
        .with_client_cert_verifier(Arc::new(Known(move |key: &_| runtime.knows_buyer(key))))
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
    // P12, P13: capture this at completion, before waiting for a wallet drain.
    completed_ms: u64,
    admission: Admission,
    certificate: Option<Value>,
    certified: bool,
    receipt: Option<Value>,
    request_id: Option<String>,
    /// X6: the proved C2 buyer key of a protected request, whose package is
    /// kept until acknowledged.
    protected: Option<[u8; 32]>,
    incomplete: bool,
}

struct PendingReceipt {
    id: String,
    /// X6.2: the core keeps a protected package until the buyer's verified
    /// acknowledgement; only then may it be deleted. X6.2: it keeps the
    /// proved C2 buyer key of its deal, which authorizes only the read and
    /// the matching acknowledgement of this receipt after the stream ends.
    protected: Option<[u8; 32]>,
    /// X6.2: the verified acknowledgement. A released protected entry keeps
    /// it with an empty id while its deal lasts, so an identical
    /// acknowledgement stays idempotent.
    acked: Option<[u8; 32]>,
    /// X6: the core gave its final record without a complete package. Nothing
    /// can acknowledge it, so it is kept only while its deal lasts.
    incomplete: bool,
}

type Receipts = HashMap<([u8; 64], u64), PendingReceipt>;

/// The certificate, `certified`, the receipt envelope, and whether protected
/// evidence is incomplete.
type ReceiptRead = (Option<Value>, bool, Option<Value>, bool);

/// The parts of the seller program's Sandbox run (GOSH Sandbox §§1-5). Its module route is
/// `module_hosting::ModuleHosting`.
pub struct SandboxRun {
    pub lifecycle: crate::sandbox_run::Lifecycle,
    pub market: Arc<dyn crate::sandbox_run::Market>,
    pub hosting: Arc<dyn crate::sandbox_run::Hosting>,
    pub authorization: Arc<dyn crate::daughter::Authorization>,
}

pub struct Runtime {
    seller: Shared,
    miner: reqwest::Client,
    miner_socket: PathBuf,
    chain: Arc<dyn Chain>,
    tls: TlsIdentity,
    local: AsyncMutex<LocalData>,
    /// T §10.7: receipt IDs by stream and request number, owned by the dispatcher.
    store: Arc<AsyncMutex<()>>,
    dispatch: AsyncMutex<Receipts>,
    /// X6.2: the C2 buyers of the protected receipts that `dispatch` keeps, also of ended deals.
    readers: Mutex<HashSet<[u8; 32]>>,
    /// T §10.7: the finished receipts that the miner is still to delete.
    deletes: Mutex<Vec<String>>,
    /// P18: wakes the one task that drains the wallet write queue.
    wake: Notify,
    /// Every read of the event view: T §10.4 wakes a tool-data read after its failure, and
    /// `viewed` looks at the deals of the running requests again.
    chain_read: Notify,
    drained: Notify,
    refresh_lock: AsyncMutex<()>,
    /// Requests missing a handover subscribe to the next background read.
    next_view: Mutex<watch::Sender<Option<bool>>>,
    writes: Mutex<VecDeque<WalletCall>>,
    /// P19: suppress repeated reports while the same queued work awaits funding.
    shortages: Mutex<HashSet<([u8; 64], String, u128)>>,
    completions: Mutex<VecDeque<Completion>>,
    controls: Mutex<VecDeque<Action>>,
    nonce: AsyncMutex<u64>,
    observed_nonce: std::sync::atomic::AtomicU64,
    /// P13: the guest clock the seller program reads and sets.
    clock: Arc<dyn GuestClock>,
    /// P2: wakes the buyer listener after a `config` was applied.
    configured: Notify,
    /// P17, T §6.1: a body made the miner start fresh with new keys.
    fresh: Notify,
    /// X6: the qualifications obtained for buyers.
    qualifications: evidence::Qualifications,
    /// The protected facts a test supplies.
    #[cfg(test)]
    test_facts: Mutex<Option<evidence::ProtectedFacts>>,
    /// T §10.6, X6.2: the buyer sockets held now, from accept until close, and
    /// the qualifications.
    buyers: Arc<Buyers>,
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
        // The standalone facade supplies its own store. Here only the miner
        // can tell whether a complete replacement will fit (T §6.1).
        seller.signer_paused.store(true, Ordering::SeqCst);
        seller.room.store(0, Ordering::SeqCst);
        if seller.identities.tls_spki_sha256 != tls.spki_sha256() {
            return Err("seller TLS identity does not match the generated key".into());
        }
        let miner = miner_client(miner_socket.clone())?;
        Ok(Arc::new(Self {
            seller,
            miner,
            miner_socket,
            chain,
            tls,
            local: AsyncMutex::new(LocalData {
                tls_declared: false,
                wallet_seq: None,
                config_seq: None,
                policy_seq: None,
                wallet: None,
            }),
            store: Arc::new(AsyncMutex::new(())),
            dispatch: AsyncMutex::new(Receipts::new()),
            readers: Mutex::default(),
            deletes: Mutex::default(),
            wake: Notify::new(),
            chain_read: Notify::new(),
            drained: Notify::new(),
            refresh_lock: AsyncMutex::new(()),
            next_view: Mutex::new(watch::Sender::new(None)),
            writes: Mutex::new(VecDeque::new()),
            shortages: Mutex::default(),
            completions: Mutex::new(VecDeque::new()),
            controls: Mutex::new(VecDeque::new()),
            nonce: AsyncMutex::new(0),
            observed_nonce: Default::default(),
            clock,
            configured: Notify::new(),
            fresh: Notify::new(),
            qualifications: evidence::Qualifications::default(),
            #[cfg(test)]
            test_facts: Mutex::new(None),
            buyers: Arc::default(),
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
        let wallet_after_body = wallet.is_none();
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
                // T §6.1, §10.13: a cleared release view makes no keys, so a new miner still waits.
                if sent.1["critical_at"].is_u64() || miner_sign_key(&miner).await.is_some() {
                    break sent;
                }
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
        // P1, P19: after a handoff the first view had no wallet. Replay its
        // deals before the recovered invoice outcomes, as on a restart.
        if wallet_after_body && !nonces.is_empty() {
            loop {
                match chain.next_events().await {
                    Ok(update) => {
                        read = update.block_time_ms;
                        keep_once(&mut events, &mut ids, update.events);
                        pause = 0;
                        break;
                    }
                    Err(_) => {
                        tokio::time::sleep(failed_read_pause(&mut pause, &view, &*clock)).await
                    }
                }
            }
        }
        // M §5.8: a failed Wallet page is a failed startup read.
        let calls = loop {
            match chain.restored_calls(&nonces).await {
                Ok(calls) => break calls,
                Err(_) => tokio::time::sleep(failed_read_pause(&mut pause, &view, &*clock)).await,
            }
        };
        finish_history(&mut events, &mut ids, calls);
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
        let _ = runtime.apply_update(ChainUpdate {
            block_time_ms: read,
            events,
        });
        runtime.open_selection().await;
        // P17: that body was this start's.
        runtime.seller.admitted_delivered(delivered);
        runtime.read_owned().await;
        Ok(runtime)
    }
    /// P3, T §10.7: stores unsent certificates with the TLS key. A failed store stops admission
    /// until one succeeds, after a `413 too_large` once the state shrinks
    /// (T §15, P10); a `413` still permits sending certificates from memory
    /// only when the miner does not seal (M P10, T §10.7).
    async fn save_state(&self) -> bool {
        self.store_snapshot(false).await
    }

    pub(crate) fn assignments(&self) -> &crate::sandbox_run::Assignments {
        &self.seller.assignments
    }

    pub(crate) async fn save_assignments(&self) -> bool {
        self.store_snapshot(true).await
    }

    async fn store_snapshot(&self, assignment: bool) -> bool {
        // A later snapshot must never be overwritten by an older admission.
        let _store = self.store.lock().await;
        // M P10: a withheld send tries the store again until it fits.
        if assignment || self.seller.withholding() {
            self.seller.retry_state();
        }
        let Some(state) = self.seller.take_state() else {
            return !self.seller.withholding();
        };
        let bytes = self.seller.keep_room();
        match put_state(&self.miner, &self.tls, &state, bytes).await {
            Ok(()) => {
                self.seller.state_refused(false);
                true
            }
            Err(error) => {
                self.seller.state_refused(true);
                if error.status == 413 && !assignment {
                    !self.seller.withholding()
                } else {
                    self.seller.unsent_failed();
                    false
                }
            }
        }
    }
    /// P10: only an accepted PUT measures space beside the other tools.
    /// Grow with the actual outstanding work. At the disk edge ask for
    /// exactly one more certificate, without changing the last good state
    /// or marking any existing send refused when the probe fails.
    async fn reserve_record(&self) -> Option<usize> {
        let held = self.seller.held_bytes();
        let need = held + self.seller.record_size();
        if self.seller.room.load(Ordering::SeqCst) >= need {
            return Some(self.seller.room.load(Ordering::SeqCst));
        }
        let state = self.seller.snapshot();
        // Extend the working set geometrically, but do not allocate a
        // snapshot larger than T §6.1 even for a rejected probe.
        let grow = (held + need).min(crate::state::SEALED_STATE);
        if need > grow {
            return None;
        }
        let room = match put_state(&self.miner, &self.tls, &state, grow).await {
            Ok(()) => grow,
            Err(error) if error.status == 413 && grow > need => {
                if put_state(&self.miner, &self.tls, &state, need)
                    .await
                    .is_err()
                {
                    return None;
                }
                need
            }
            Err(_) => return None,
        };
        Some(room)
    }

    /// G8, X1: each deal's actual native balance, read after the event view;
    /// P19: so is the state of each frozen contract that refused a call; B §2: so is whether each
    /// new version earns; W1: so is the key of a paused seller.
    async fn read_accounts(&self) {
        self.read_signer().await;
        futures_util::stream::iter(self.seller.streams())
            .for_each_concurrent(None, |stream| async move {
                // P12: the finalized native S1 replay bits cover both #13 and #14,
                // including a lost Book report. Keep a single balance observation.
                if self.seller.read_settlements(&stream) {
                    if let Ok(Some(account)) = self.chain.native_account(stream).await {
                        self.seller.finalized_account(&stream, &account);
                        self.seller.stream_balance(&stream, Some(account.shell));
                        return;
                    }
                }
                let balance = self.chain.stream_balance(stream).await;
                self.seller.stream_balance(&stream, balance);
            })
            .await;
        self.read_owned().await;
        for account in self.seller.unpaid_accounts() {
            self.funded(account).await;
        }
        for (model, provider, signed_at) in self.seller.unread_versions() {
            if let Some(earns) = self.earns(&model, &provider, signed_at).await {
                self.seller
                    .version_earns(&model, &provider, signed_at, earns);
            }
        }
    }

    /// P19: whether a call without an outcome never ran. G8: the finalized balance of each account
    /// of the seller wallet whose read is due. A read without an answer stays due.
    async fn read_owned(&self) {
        let identities = &self.seller.identities;
        let wallet = &identities.wallet_address;
        for (nonce, to) in self.seller.unresolved_calls() {
            if self.chain.never_ran(wallet, nonce, &to).await {
                self.seller.never_ran(nonce);
            } else if self.seller.withdrawal_pending(nonce) {
                if let Ok(Some(book)) = self.chain.native_account(to).await {
                    self.seller.reconcile_withdrawal(nonce, &book);
                }
            }
        }
        let others = self.chain.owned_accounts(wallet, &identities.wallet);
        let due = self.seller.due_accounts(&others);
        futures_util::stream::iter(due)
            .for_each_concurrent(None, |account| async move {
                if self.seller.book_model(&account).is_some() {
                    self.funded(account).await;
                    return;
                }
                if Some(account) == boosts_account(self.chain.market(), wallet) {
                    let boost = async {
                        let native = self.chain.native_account(account).await.ok()??;
                        let state = crate::mining::Boosts::read(&native.data).ok()?;
                        let (balance, rent) = self.chain.active_balance(account).await.ok()??;
                        let floor = state.working_floor(rent).ok()?;
                        let available = balance.min(native.shell);
                        if let Ok(Some(message)) | Err(message) =
                            state.working_balance(available, rent)
                        {
                            eprintln!("Boosts working balance: {message}");
                        }
                        self.seller.restore_boosts(account, available, floor);
                        Some(())
                    };
                    if boost.await.is_none() {
                        self.seller.account_unread(&account);
                    }
                    return;
                }
                match self.chain.active_balance(account).await {
                    Ok(Some((balance, debt))) => {
                        self.seller.restore_account(account, balance, debt)
                    }
                    Ok(None) => {}
                    Err(_) => self.seller.account_unread(&account),
                }
            })
            .await;
    }

    /// B §2, §3: whether the version `signed_at` of this offer earns idle credit: its Book stored
    /// it as eligible and the mining list held its endpoint then. None until the Book's account
    /// shows this version, and while an account cannot be read.
    async fn earns(&self, model: &str, provider: &str, signed_at: u64) -> Option<bool> {
        let (wallet, endpoint) = (
            self.seller.identities.wallet_address,
            provider_digest(provider),
        );
        let book = self.chain.native_account(self.seller.book(model)).await;
        let book = book.ok()??.data;
        let (eligible, at) = mining::stored_version(&book, &wallet, &endpoint, signed_at)?;
        if !eligible {
            return Some(false);
        }
        self.chain.idle_boost_eligible(endpoint, at, at + 1).await
    }

    async fn open_selection(&self) {
        open_selection(&self.seller, &*self.chain).await;
    }

    /// P7, P19, G8: whether the account has its fixed minimum; an unknown state holds nothing.
    /// What a Book lacks is on its way then.
    async fn funded(&self, account: [u8; 64]) -> bool {
        let funds = self.chain.funds(account).await;
        if funds.is_none() {
            self.seller.account_unread(&account);
        }
        funds.is_none_or(|funds| self.seller.account_funds(&account, &funds))
    }

    pub async fn refresh(&self) -> Result<(), SellerError> {
        let _refresh = self.refresh_lock.lock().await;
        let local = self.refresh_local(true).await;
        let mut clock = Ok(());
        self.chain
            .read_view(&mut || {}, &mut |update| clock = self.apply_update(update))
            .await
            .map_err(|_| SellerError::not_ready())?;
        self.open_selection().await;
        self.read_accounts().await;
        self.dispatch_actions(None).await?;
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
                let mut wallet = Zeroizing::new(bytes);
                let id = wallet_id(&wallet, &*self.chain).ok_or_else(SellerError::not_ready)?;
                if id != self.seller.identities.wallet {
                    return Err(SellerError::not_ready());
                }
                wallet.drain(..32);
                let key = self
                    .chain
                    .wallet_public_key(&wallet)
                    .map_err(|_| SellerError::not_ready())?;
                self.declare("wallet_id", id).await?;
                // GOSH Sandbox §3: a miner that restarted learns the keys of the open rentals again.
                // The current key is the last.
                if local.wallet_seq.is_none() {
                    for kept in self.assignments().order_keys() {
                        let kept = kept.verifying_key().to_bytes();
                        self.declare("wallet_ed25519", kept).await?;
                    }
                }
                self.declare("wallet_ed25519", key).await?;
                local.wallet = Some(wallet);
                local.wallet_seq = Some(seq);
                // The last answer was about the key before this one.
                self.seller.signer_paused.store(true, Ordering::SeqCst);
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
                self.configured.notify_one();
                changed = true;
            }
        }
        self.authorized(local.wallet.as_deref().map(Vec::as_slice))
            .await;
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
        // W1: the owner client may have advanced this same Wallet in another process.
        let wallet = self.seller.identities.wallet_address;
        let observed = update
            .events
            .iter()
            .filter(|e| e.source == wallet && e.name == "tee.wallet.sent")
            .filter_map(|e| e.data["nonce"].as_u64())
            .max()
            .unwrap_or_default();
        self.observed_nonce
            .fetch_max(observed, std::sync::atomic::Ordering::Relaxed);
        if self.chain.cursors_advanced() {
            self.seller.seen_turn();
        }
        let age = self.chain.newest_block_age();
        self.seller.view_incomplete(self.chain.incomplete());
        let result =
            self.seller
                .apply_read_update(update.block_time_ms, update.events, &*self.clock, age);
        self.seller.update_event_pace(&*self.chain);
        result
    }
    /// P13: the guest time in seconds at a use of the clock.
    fn now(&self) -> u64 {
        self.clock.now_ms() / 1000
    }
    /// P10: the guest kernel's monotonic clock in milliseconds.
    fn mono(&self) -> u64 {
        self.clock.monotonic_ms()
    }

    /// P12. One serialized producer creates the signed lists before taking
    /// any wallet lock. An unresolved ingress cannot restart the queue clock.
    async fn prepare_lists(&self) -> Result<(), SellerError> {
        let replies = self.seller.due_invoices(self.clock.now_ms(), false);
        if replies.is_empty() {
            return Ok(());
        }
        // A wallet event can release just one nonce. Reuse each signed
        // list still waiting for ingress instead of serially signing the
        // entire backlog before every send. P12 fixes the original for
        // each (stream, n). Regrouping changes the ordered numbers.
        let mut ready = self
            .writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|call| call.body.get("list").is_some())
            .map(|call| (call.to, call.numbers()))
            .collect::<HashSet<_>>();
        let mut failed = false;
        for rows in replies {
            let stream = rows[0].to;
            let Some((model, core)) = self.seller.issue_key(&stream) else {
                continue;
            };
            let originals = rows
                .iter()
                .map(|record| {
                    let n = record.body["n"]
                        .as_u64()
                        .ok_or_else(SellerError::malformed)?;
                    let cert = crate::calls::certificate(&record.body)?;
                    Ok((n, cert))
                })
                .collect::<Result<Vec<_>, SellerError>>()?;
            let numbers = originals.iter().map(|(n, _)| *n).collect();
            if ready.remove(&(stream, numbers)) {
                continue;
            }
            match crate::sign_invoice(&self.miner, stream, model, core, &originals).await {
                Ok(signed) => self
                    .writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(signed),
                Err(_) => {
                    failed = true;
                }
            }
        }
        // A later completion or settlement can change a waiting group.
        // Leave unchanged calls in wallet order, including an unpaid head.
        if !ready.is_empty() {
            self.writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|call| {
                    call.body.get("list").is_none() || !ready.contains(&(call.to, call.numbers()))
                });
        }
        if failed {
            Err(SellerError::not_ready())
        } else {
            Ok(())
        }
    }

    /// P18: `aside` takes the offers to sign and the steps of the books (`run_aside`); without one
    /// each runs in its turn.
    async fn dispatch_actions(
        &self,
        aside: Option<&mpsc::UnboundedSender<Action>>,
    ) -> Result<(), SellerError> {
        let mut receipts = self.dispatch.lock().await;
        let mut failed = false;
        // T section 10.9: each held probe claim asks for its group's outcome
        // once in each dispatch, so its slots return as soon as it ended.
        self.seller.claims_due();
        // X6, X6.2: a deal's qualifications end with the deal, and their core
        // routes once they can authorize no request.
        self.qualifications.forget(
            |deal| self.seller.deal_parties(deal).is_none(),
            |deal| {
                let (_, _, provider, model) = self.seller.deal_parties(deal)?;
                self.protected_facts(deal, &provider, &model)
            },
        );
        // P3, T §15: each finished certificate goes into the kept unsent
        // certificates whatever the clock; sending decides the rest.
        let completions =
            std::mem::take(&mut *self.completions.lock().unwrap_or_else(|e| e.into_inner()));
        // T §10.7: a receipt without a kept certificate can be deleted.
        // One without the miner's answer is deleted again.
        let mut deletes =
            std::mem::take(&mut *self.deletes.lock().unwrap_or_else(|e| e.into_inner()));
        for completion in completions {
            let key = (completion.admission.deal, completion.admission.n);
            let (protected, incomplete) = (completion.protected, completion.incomplete);
            match self.seller.finish_at(
                &completion.admission,
                completion.certificate,
                completion.certified,
                completion.receipt,
                completion.completed_ms,
            ) {
                Ok(calls) => {
                    if let Some(id) = completion.request_id {
                        if calls.is_empty() && protected.is_none() {
                            deletes.push(id);
                        } else {
                            // X6.2: a protected receipt without a kept
                            // certificate waits only for its acknowledgement.
                            receipts.insert(
                                key,
                                PendingReceipt {
                                    id,
                                    protected,
                                    acked: None,
                                    incomplete,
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
                    self.seller.unknown_result(&completion.admission);
                    deletes.extend(completion.request_id);
                    failed = true
                }
            }
        }
        *self.readers.lock().unwrap_or_else(|e| e.into_inner()) = receipts
            .values()
            .filter_map(|receipt| receipt.protected)
            .collect();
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
                let action = match (aside, action) {
                    (Some(aside), action @ (Action::SignOffer { .. } | Action::Book { .. })) => {
                        let _ = aside.send(action);
                        continue;
                    }
                    (_, action) => action,
                };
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
        // Completions and restart replay only wake this dispatcher. Only
        // a G4 signed list can be submitted by the seller wallet.
        self.writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|call| {
                !matches!(call.method.as_str(), "invoice" | "refusal")
                    || call.body.get("list").is_some()
            });
        if self.prepare_lists().await.is_err() {
            failed = true;
        }
        self.writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .make_contiguous()
            .sort_by_cached_key(|call| self.seller.send_rank(call));
        // T §15, §10.12: try to store the certificate before sending it.
        // After a failed `PUT` other than `413`, the next dispatch saves again.
        let can_send = self.save_state().await;
        // P19: an unpaid wallet sends nothing before a newer block.
        {
            let writes = self.writes.lock().unwrap_or_else(|e| e.into_inner());
            self.shortages
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|(to, method, _)| {
                    writes.iter().any(|c| &c.to == to && &c.method == method)
                });
        }
        let count = if self.seller.wallet_unpaid() {
            0
        } else {
            self.writes.lock().unwrap_or_else(|e| e.into_inner()).len()
        };
        for _ in 0..count {
            let Some(mut call) = self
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
            if matches!(call.method.as_str(), "invoice" | "refusal") && call.value > 0 {
                // G6, P12: keep the signed group queued before allocating a
                // nonce if the wallet cannot fund this list and its report.
                if let Some(balance) = self
                    .chain
                    .wallet_balance(self.seller.identities.wallet_address)
                    .await
                {
                    if balance < call.invoice_budget()? {
                        self.writes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push_back(call);
                        continue;
                    }
                }
            }
            // P8, P16: the next `sell` of an offer, or handover of a deal, waits
            // for the outcome of the one before.
            let fuel = self.seller.call_fuel(&call);
            if !self.seller.flight_free(&call) {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                continue;
            }
            // P15: a close brings what the deal lacks now. Without the account's state it waits.
            if call.method == "close" {
                let now = self.seller.newest_block_s();
                let Some(value) = self.chain.close_funding(call.to, now).await else {
                    self.writes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(call);
                    failed = true;
                    continue;
                };
                call.value = value;
            }
            if !self.can_pay(&call, fuel).await {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                continue;
            }
            let mut nonce = self.nonce.lock().await;
            let Ok(next_nonce) = wallet_nonce(
                (*nonce).max(
                    self.observed_nonce
                        .load(std::sync::atomic::Ordering::Relaxed),
                ),
                self.clock.now_ms(),
            ) else {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            };
            let local = self.local.lock().await;
            let active = self
                .authorized(local.wallet.as_deref().map(Vec::as_slice))
                .await;
            let Some(wallet) = local.wallet.as_ref().filter(|_| active) else {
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
            if call.method == "invoice" && self.seller.sealing() && !self.save_state().await {
                self.seller.flight_unsent(next_nonce);
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(call);
                failed = true;
                continue;
            }
            self.seller.update_event_pace(&*self.chain);
            *nonce = next_nonce;
            let handover = call.method == "handover";
            match self
                .chain
                .wallet_send_with_fuel(wallet, next_nonce, call.clone(), fuel)
                .await
            {
                // P19: nothing shows that the node refused the call, which may
                // still run, so it stays in flight with its nonce until its
                // native outcome or the chain's proof that it never ran; it is
                // not sent again on silence.
                Err(SendError::Unknown { .. }) => {
                    failed = true;
                }
                Err(SendError::Refused(error)) => {
                    // P19: the call never ran, so its attempt ends; an unpaid
                    // wallet keeps the call first and sends nothing else in
                    // this pass.
                    let unpaid = error.contains(UNPAID);
                    self.seller.flight_unsent(next_nonce);
                    self.seller.update_event_pace(&*self.chain);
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
                }
            }
            drop(local);
            drop(nonce);
            // P16: a deal read during this send gets its handover in the next dispatch, before the
            // calls that still wait here. Each dispatch sends the handovers of its start and then
            // at least one other call, so besides the calls before it a call waits for at most one
            // handover of each new deal and for the certificates of the closing ones.
            if !handover && self.seller.handover_waits() {
                self.wake.notify_one();
                break;
            }
        }
        self.save_state().await;
        // P12: the miner retains each original through settlement, including
        // a silent W1 attempt and a rejected list awaiting a new signature.
        receipts.retain(|(stream, n), receipt| {
            let lasts = self.seller.deal_parties(stream).is_some();
            let ready = self.seller.kept_receipt(stream, *n).is_none()
                && (receipt.protected.is_none()
                    || receipt.acked.is_some()
                    || receipt.incomplete && !lasts);
            if ready && !receipt.id.is_empty() {
                deletes.push(std::mem::take(&mut receipt.id));
            }
            !ready || receipt.protected.is_some() && lasts
        });
        for id in deletes {
            let deleted = self
                .miner
                .delete(format!("http://miner/v1/receipts/{id}"))
                .send()
                .await;
            if deleted.map_or(true, |answer| unanswered(answer.status())) {
                let mut deletes = self.deletes.lock().unwrap_or_else(|e| e.into_inner());
                deletes.push(id);
            }
        }
        if failed {
            Err(SellerError::not_ready())
        } else {
            Ok(())
        }
    }

    async fn can_pay(&self, call: &WalletCall, fuel: u128) -> bool {
        let Ok(needed) = call.cost_with_fuel(fuel) else {
            // The encoder reports malformed calls through the usual refusal path.
            return true;
        };
        let Ok(shortfall) = self
            .chain
            .wallet_shortfall(self.seller.identities.wallet_address, needed)
            .await
        else {
            return false;
        };
        let mut shortages = self.shortages.lock().unwrap_or_else(|e| e.into_inner());
        let key = (call.to, call.method.clone(), needed);
        if let Some((needed, balance)) = shortfall {
            if shortages.insert(key) {
                println!(
                    "{}",
                    json!({"wallet_unpaid":{"method":call.method,"to":hex::encode(call.to),"needed":needed.to_string(),"held":balance.to_string(),"missing":(needed-balance).to_string()}})
                );
            }
            return false;
        }
        shortages.remove(&key);
        true
    }

    /// W1, P19, GOSH Sandbox §5: one Sandbox call of the seller wallet, in the same nonce order
    /// as the market's calls. Only a node's refusal, or nothing sent, is a refusal; a lost answer
    /// is unknown and its nonce stays used.
    pub async fn sandbox_send(&self, call: WalletCall) -> crate::sandbox_run::Submission {
        let fuel = self.seller.call_fuel(&call);
        self.sandbox_funded(call, fuel).await
    }

    pub(crate) async fn sandbox_funded(
        &self,
        call: WalletCall,
        fuel: u128,
    ) -> crate::sandbox_run::Submission {
        use crate::sandbox::Outcome;
        use crate::sandbox_run::Submission;
        let not_sent = Submission {
            outcome: Outcome::Refused,
            nonce: None,
            status: None,
        };
        let mut nonce = self.nonce.lock().await;
        let Ok(next_nonce) = wallet_nonce(
            (*nonce).max(
                self.observed_nonce
                    .load(std::sync::atomic::Ordering::Relaxed),
            ),
            self.clock.now_ms(),
        ) else {
            return not_sent;
        };
        let local = self.local.lock().await;
        let active = self
            .authorized(local.wallet.as_deref().map(Vec::as_slice))
            .await;
        let Some(wallet) = local.wallet.as_ref().filter(|_| active) else {
            return not_sent;
        };
        if !self.can_pay(&call, fuel).await {
            return not_sent;
        }
        *nonce = next_nonce;
        let (actual, sent) = self
            .chain
            .operator_send_funded(wallet, next_nonce, call, fuel)
            .await;
        *nonce = actual;
        Submission::of(actual, sent)
    }

    /// P1: the wallet key, once the miner's tool data gave it.
    /// W1: checks the installed tool secret against the current Wallet state.
    pub async fn signing_enabled(&self) -> bool {
        self.wallet().await.is_some()
    }

    pub(crate) async fn wallet(&self) -> Option<Zeroizing<Vec<u8>>> {
        let key = self.local.lock().await.wallet.clone()?;
        self.authorized(Some(&key)).await.then_some(key)
    }

    /// Only an answer of the chain changes what is known: a read without one keeps the last answer.
    async fn authorized(&self, key: Option<&[u8]>) -> bool {
        let identity = &self.seller.identities;
        let signer = key.and_then(|key| self.chain.wallet_public_key(key).ok());
        let paused = &self.seller.signer_paused;
        if signer.is_none() {
            paused.store(true, Ordering::SeqCst);
        } else if let Ok((id, current)) = self.chain.wallet_binding(identity.wallet_address).await {
            let active = id == identity.wallet && current == signer;
            paused.store(!active, Ordering::SeqCst);
        }
        !paused.load(Ordering::SeqCst)
    }

    /// W1: a paused seller has no call to send, so the event view's reader asks for the key again. While a
    /// call holds the key, that call has just asked.
    async fn read_signer(&self) {
        if self.seller.signer_paused.load(Ordering::SeqCst) {
            if let Ok(local) = self.local.try_lock() {
                self.authorized(local.wallet.as_deref().map(Vec::as_slice))
                    .await;
            }
        }
    }

    /// P17: the `critical_at` of the last body that the miner accepted.
    pub(crate) fn accepted_critical_at(&self) -> u64 {
        self.seller.accepted_critical_at()
    }

    /// T §10.10: the core's answer to the offer `body`.
    async fn sign_offer(&self, body: &Value) -> Result<reqwest::Response, SellerError> {
        if self.wallet().await.is_none() {
            return Err(SellerError::not_ready());
        }
        self.miner
            .post("http://miner/v1/offer")
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(offer_request(body)?)
            .send()
            .await
            .map_err(|_| SellerError::not_ready())
    }

    /// P8, P18: signs the offers beside the wallet write queue, because the miner first reads the
    /// evidence of a protected offer from its provider: a provider that does not answer holds up
    /// nothing else. One signature of a pair is open at a time: the pending offer of the pair takes
    /// the place of the one before. A failed one is asked again in the next dispatch.
    ///
    /// P7: the steps of a missing book run there too, one after another for each model.
    async fn run_aside(self: Arc<Self>, mut actions: mpsc::UnboundedReceiver<Action>) {
        let mut running = JoinSet::new();
        let mut open = HashMap::<_, AbortHandle>::new();
        let mut books = HashMap::<_, Arc<AsyncMutex<()>>>::new();
        while let Some(action) = actions.recv().await {
            while running.try_join_next().is_some() {}
            let (model, body) = match &action {
                Action::SignOffer { model, body } => (model, body),
                Action::Book { model } => {
                    let turn = books.entry(model.clone()).or_default().clone();
                    let runtime = self.clone();
                    running.spawn(async move {
                        let _turn = turn.lock().await;
                        runtime.run_one_aside(action).await;
                    });
                    continue;
                }
                _ => continue,
            };
            if !self.seller.pending_offer(model, body) {
                continue;
            }
            let pair = (model.clone(), body["provider"].to_string());
            if let Some(before) = open.remove(&pair) {
                before.abort();
            }
            let runtime = self.clone();
            let signature = running.spawn(async move { runtime.run_one_aside(action).await });
            open.insert(pair, signature);
        }
    }

    async fn run_one_aside(&self, action: Action) {
        if self.run_control(&action).await.is_ok() {
            self.wake.notify_one();
        } else {
            let mut controls = self.controls.lock().unwrap_or_else(|e| e.into_inner());
            controls.push_back(action);
        }
    }

    async fn run_control(&self, action: &Action) -> Result<(), SellerError> {
        match action {
            Action::SignOffer { model, body } if !self.seller.pending_offer(model, body) => {
                return Ok(());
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
                if !self.seller.pending_attestation(nonce) {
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
                self.seller.attested_for(nonce, report)
            }
            Action::SignOffer { model, body } => {
                // P7, G8: a Book below its minimum is filled up before an offer goes there.
                if !self.funded(self.seller.book(model)).await {
                    return Err(SellerError::not_ready());
                }
                let mut signed = body.clone();
                if body["boost_previous_signed_at"].as_u64().unwrap_or(0) != 0 {
                    let interval = self.seller.idle_boost_interval(model, body);
                    let eligible = if let Some((endpoint, from, through)) = interval {
                        // An unresolved history claims nothing, and the offer is renewed.
                        self.chain
                            .idle_boost_eligible(endpoint, from, through)
                            .await
                            == Some(true)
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
                let mut response = self.sign_offer(&signed).await?;
                // T §10.10: the core refuses a protected offer that would end after its evidence,
                // and only a signed answer shows that end: the same offer with half of the life,
                // until one is signed. That one is not sold.
                let now = self.now();
                let mut life = body["expires_at"].as_u64().unwrap_or(0).saturating_sub(now);
                while response.status() == http::StatusCode::BAD_REQUEST
                    && signed.get("tee_profile_sha256").is_some()
                    && life > 1
                {
                    life /= 2;
                    signed["expires_at"] = json!(now + life);
                    response = self.sign_offer(&signed).await?;
                }
                if !response.status().is_success() {
                    // X6: the evidence shows no protected route of this pair;
                    // the next offer sells it as ordinary inference.
                    if response.status() == http::StatusCode::UNPROCESSABLE_ENTITY
                        && signed.get("tee_profile_sha256").is_some()
                    {
                        self.seller.evidence_refused(model, &signed, self.now());
                        return Ok(());
                    }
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
                let (now, mono) = (self.now(), self.mono());
                if signed["expires_at"] != body["expires_at"] {
                    return self.seller.evidence_ends(model, &signed, &reply, now, mono);
                }
                self.seller
                    .signed_offer_for(model, body, signed, reply, now, mono)
            }
            Action::Bill { stream, last } => {
                let Some((model, core)) = self.seller.issue_key(stream) else {
                    return Ok(());
                };
                let bill = crate::sign_bill(&self.miner, *stream, model, core, *last).await?;
                self.seller.bill_signed(stream);
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(bill);
                Ok(())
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
            // P7: the book's actual native account decides: one without code is paid what it
            // lacks of the opening funding, then deployed; one with code exists. A failed read, a
            // payment that the account does not show yet, or a deploy without a native outcome is
            // read again; the original deploy is awaited at its node, and only its definitive
            // rejection or its `expire_at` lets another deploy go out.
            Action::Book { model } => {
                let method = self.seller.method(model);
                let account = self.chain.book_account(model, method).await;
                self.seller.book_read(model, account.is_ok());
                let account = account.map_err(|_| SellerError::not_ready())?;
                let funding = match account {
                    BookAccount::Initialized => Ok(0),
                    _ => self.chain.book_init_funding().await,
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
                        // P18: the deploy is no wallet send and holds none up.
                        let wallet = self.wallet().await.ok_or_else(SellerError::not_ready)?;
                        match self.chain.deploy_book(&wallet, model, method).await {
                            Ok(()) => return Ok(()),
                            Err(SendError::Unknown { message_hash, node }) => {
                                let now_ms = self.clock.now_ms();
                                let status = node.zip(message_hash);
                                self.seller.book_deploy_pending(model, now_ms, status);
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

    /// GOSH Sandbox §§1-5: `serve` and, beside it, the seller program's Sandbox run
    /// (`sandbox_run::run`) with the hosting route it is given, once `sandbox` gives it. The
    /// serving ends both.
    pub async fn serve_with_sandbox(
        self: Arc<Self>,
        sandbox: impl std::future::Future<Output = SandboxRun>,
    ) -> Result<(), String> {
        let run = async {
            let SandboxRun {
                lifecycle,
                market,
                hosting,
                authorization,
            } = sandbox.await;
            crate::sandbox_run::run(lifecycle, &*market, &*hosting, &*authorization).await
        };
        tokio::select! {
            served = self.serve(None) => served,
            () = run => Err("the Sandbox run ended".into()),
        }
    }

    /// P12: a controlled stop allows the view and wallet workers to finish.
    /// No new timer may turn uncertain delivery into permission to stop.
    pub(crate) async fn drain_for_stop(&self) {
        self.seller.plan_stop();
        self.wake.notify_one();
        loop {
            let progressed = self.drained.notified();
            if self.seller.drained() {
                let _dispatch = self.dispatch.lock().await;
                if self.seller.drained() && self.save_state().await {
                    return;
                }
            }
            progressed.await;
        }
    }

    /// Serves buyers until the miner starts fresh (P17, T §6.1); then the caller repeats the
    /// start (P1). The deals made with the old keys are not served (P3).
    /// P3, P10-P12: a crash can precede even the request id header.
    /// This task belongs to serve and never holds the dispatcher across a read.
    async fn recover_receipt(self: Arc<Self>, stream: [u8; 64], n: u64) {
        let context = hex::encode(crate::state::request_context(stream, n));
        let url = format!("http://miner/v1/receipts/by-context/{context}");
        let mut pause = 0;
        let id = loop {
            let (status, body) = start_answer(&self.miner, &url).await;
            if status == http::StatusCode::NOT_FOUND {
                return;
            }
            if let Some(id) = strict_json(&body)
                .ok()
                .and_then(|v| v["request_id"].as_str().map(str::to_owned))
                .filter(|id| status.is_success() && decode_hex::<16>(id).is_ok())
            {
                break id;
            }
            start_pause(&mut pause, "receipt lookup").await;
        };
        loop {
            let view = self.chain_read.notified();
            if let Some(admission) = self.seller.receipt_admission(stream, n) {
                let protected = self
                    .seller
                    .deal_protected_profile(&stream)
                    .and_then(|_| self.seller.deal_parties(&stream).map(|p| p.0));
                let Ok((certificate, certified, receipt, incomplete)) = self
                    .receipt_read(&admission, &id, protected.is_some())
                    .await
                else {
                    return;
                };
                // P3: a sealed invoice already owns its number and original.
                // Reattach only the miner's deletion obligation.
                if self.seller.reattach_receipt(&stream, n, &receipt) {
                    self.dispatch.lock().await.insert(
                        (stream, n),
                        PendingReceipt {
                            id,
                            protected,
                            acked: None,
                            incomplete,
                        },
                    );
                } else {
                    self.completions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(Completion {
                            completed_ms: self.clock.now_ms(),
                            admission,
                            certificate,
                            certified,
                            receipt,
                            request_id: Some(id),
                            protected,
                            incomplete,
                        });
                }
                self.wake.notify_one();
                return;
            }
            view.await;
        }
    }

    /// P2: without a `listener` it listens on the port of `config.address`, from the first
    /// `config` on; a new port takes the next connections, and the open ones stay.
    pub async fn serve(
        self: Arc<Self>,
        listener: impl Into<Option<TcpListener>>,
    ) -> Result<(), String> {
        let mut listener = listener.into();
        let follows = listener.is_none();
        let acceptor = self.tls.acceptor(self.clone())?;
        self.descriptors_at_serve
            .store(open_descriptors() + usize::from(follows), Ordering::SeqCst);
        let mut tasks = JoinSet::new();
        for (stream, n) in self.seller.receipt_keys() {
            tasks.spawn(self.clone().recover_receipt(stream, n));
        }
        let (aside, actions) = mpsc::unbounded_channel();
        tasks.spawn(self.clone().run_aside(actions));
        let drain = self.clone();
        tasks.spawn(async move {
            // P18: one task drains the wallet write queue. Wake-ups that come
            // while it drains make one more drain; nothing waits for it.
            loop {
                let delay = drain.seller.drain_delay(drain.clock.now_ms());
                if let Some(ms) = delay {
                    tokio::select! {
                        _=drain.wake.notified()=>{},
                        _=tokio::time::sleep(Duration::from_millis(ms))=>{},
                    }
                } else {
                    drain.wake.notified().await;
                }
                let _ = drain.dispatch_actions(Some(&aside)).await;
                drain.drained.notify_one();
            }
        });
        let background = self.clone();
        tasks.spawn(async move {
            let mut pause = 0;
            loop {
                let mut readers = None;
                let mut started = || {
                    let mut next = background.next_view.lock().unwrap();
                    readers = Some(std::mem::replace(
                        &mut *next,
                        tokio::sync::watch::Sender::new(None),
                    ));
                };
                let mut applied = false;
                let mut apply = |update| {
                    applied = background.apply_update(update).is_ok();
                    // T §10.4: a failed tool-data read or install is
                    // retried at the next read of the event view.
                    background.chain_read.notify_waiters();
                };
                let result = background.chain.read_view(&mut started, &mut apply).await;
                if let Some(readers) = readers {
                    readers.send_replace(Some(result.is_ok() && applied));
                }
                match result {
                    Ok(()) => {
                        pause = 0;
                        // P10: the event view waits only for the chain. P16: a new deal's
                        // handover needs no balance; G8: until its balance is read, the deal has
                        // no free money, so it admits no request.
                        background.wake.notify_one();
                        background.open_selection().await;
                        background.read_accounts().await;
                        // P7: a Book whose money is back gets its offer now, not after the next
                        // block.
                        background.wake.notify_one();
                        // P8: while a model of `config` has no passed probe in
                        // the status read last, each read of the event view
                        // also reads the status.
                        if background.seller.probing() && background.refresh_status().await.is_ok()
                        {
                            background.wake.notify_one();
                        }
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
        let mut open = None;
        let mut accept_pause = 0;
        loop {
            tokio::select! {
                _ = self.configured.notified(), if follows => {
                    let port = self.seller.buyer_port();
                    if let Some(port) = port.filter(|_| port != open) {
                        let bound = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await;
                        listener = Some(bound.map_err(|_| "cannot listen on the buyer port")?);
                        open = Some(port);
                    }
                }
                result = accept_buyer(listener.as_ref()) => {
                    match result {
                        // M P9: a connection beyond the budget takes the place
                        // of one without a purchase; without such a
                        // one it is closed before any of its bytes is read.
                        Ok(stream) => {
                            accept_pause = 0;
                            if let Some(held) = self.hold_buyer() {
                                let acceptor = acceptor.clone();
                                let runtime = self.clone();
                                connections.spawn(async move {
                                    let buyer = held.0.clone();
                                    tokio::select! {
                                        _ = runtime.clone().serve_buyer(acceptor, stream, buyer.clone()) => {}
                                        _ = buyer.close.notified() => {}
                                    }
                                });
                            }
                        }
                        Err(error) => {
                            if wants_resource(&error) {
                                self.give_way(|_| true);
                            }
                            tokio::select! {
                                _ = after_accept_error(&error, &mut connections, &mut accept_pause) => {}
                                _ = self.fresh.notified() => return Ok(()),
                            }
                        }
                    }
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                _ = self.fresh.notified() => return Ok(()),
            }
        }
    }

    /// Waits until a read of the event view makes `seen` true.
    async fn viewed(&self, seen: impl Fn(&Shared) -> bool) {
        loop {
            let read = self.chain_read.notified();
            if seen(&self.seller) {
                return;
            }
            read.await;
        }
    }

    /// T §10.6: asks the miner once to end the request of `context`; returns at the next read of
    /// the event view whether the miner did so. The caller asks again while its request is open: the
    /// miner answers the same when it does not know the request yet.
    async fn end_request(&self, context: [u8; 32]) -> bool {
        let mut read = std::pin::pin!(self.chain_read.notified());
        let end = self.miner.delete("http://miner/v1/infer");
        let end = end.query(&[("context", hex::encode(context))]).send();
        tokio::select! {
            answer = end => {
                read.await;
                answer.is_ok_and(|answer| answer.status().is_success())
            }
            () = read.as_mut() => false,
        }
    }

    /// P9: serves one held buyer connection, without a time limit, until either side ends it.
    async fn serve_buyer(
        self: Arc<Self>,
        acceptor: tokio_rustls::TlsAcceptor,
        stream: TcpStream,
        buyer: Arc<Buyer>,
    ) {
        // P9: the bytes of the TLS handshake count too.
        let progress = ProgressIo {
            stream,
            buyer: buyer.clone(),
        };
        let Ok(stream) = acceptor.accept(progress).await else {
            return;
        };
        let connection = Connection::new(stream);
        let stream = connection.clone();
        let _qualified = QualifiedHere {
            runtime: self.clone(),
            connection: connection.clone(),
        };
        // P9: hyper reads the next request only after the previous response ended.
        let service = service_fn(move |request| {
            let (runtime, buyer) = (self.clone(), buyer.clone());
            let connection = connection.clone();
            async move {
                buyer.asked();
                let response = runtime.handle(request, &buyer, connection).await;
                Ok::<_, Infallible>(response.map(|body| Body::new(Ending { body, buyer })))
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .header_read_timeout(None)
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await;
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        buyer: &Arc<Buyer>,
        connection: Connection,
    ) -> Response<Body> {
        // T §10.6, M P10: the body's buffer is reserved within the aggregate
        // budget before it is read; without room, the receipt-free
        // `503 not_ready` before admission, and `n` is not consumed.
        let Some(reservation) = self.reserve_body(&request, buyer).await else {
            return error_response(SellerError::not_ready());
        };
        // The body is read before the headers are checked, so a peer that has
        // not sent its request gets no early answer.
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
        let Ok(bytes) = read.await else {
            return error_response(SellerError::new(413, "too_large"));
        };
        if parts.method != http::Method::POST
            || parts.uri.query().is_some()
            || parts.version != http::Version::HTTP_11
        {
            return error_response(SellerError::malformed());
        }
        let operation = match parts.uri.path() {
            "/v1/chat/completions" => None,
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
            // P9: another operation of the deal (T §11.3), which the admission checks.
            path => {
                let path = path.strip_prefix("/v1").unwrap_or_default().to_owned();
                let content_type = parts.headers.get(http::header::CONTENT_TYPE);
                let content_type = content_type.and_then(|value| value.to_str().ok());
                match content_type.filter(|_| path.starts_with('/')) {
                    Some(content_type) => Some((path, content_type.to_owned())),
                    None => return error_response(SellerError::malformed()),
                }
            }
        };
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
        let mut incoming = match incoming {
            Ok(request) => request,
            Err(e) => return error_response(e),
        };
        let address = match decode_hex::<64>(&incoming.deal) {
            Ok(address) => address,
            Err(e) => return error_response(e),
        };
        if !self.seller.knows_handover(&address) {
            let mut view = self.next_view.lock().unwrap().subscribe();
            if view.changed().await.is_err() || *view.borrow() != Some(true) {
                return error_response(SellerError::not_ready());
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
        // P9: from here on the connection gives way to no other; one that
        // already did is closing.
        let Some(previous) = buyer.keep(address) else {
            return std::future::pending().await;
        };
        // P13, P18: the admission takes no lock shared by other deals.
        let admit = |request: &mut BuyerRequest, limit| {
            self.seller.admit_call(
                request,
                operation.clone(),
                self.clock.now_ms(),
                self.mono(),
                limit,
            )
        };
        let mut admission = admit(&mut incoming, None);
        // Other requests can take the new space first, so it is extended until this one has its
        // place or no space is left.
        while matches!(admission, Ok(None)) {
            // Serialize probes with snapshots. The task owns the guard so
            // disconnect cannot cancel a store and let an older snapshot
            // arrive late. Publish the extra space only after the caller
            // takes its place, or another buyer could take it first.
            let runtime = self.clone();
            let reserve = tokio::spawn(async move {
                let store = runtime.store.clone().lock_owned().await;
                runtime.reserve_record().await.map(|room| (store, room))
            });
            let Ok(Some((_store, room))) = reserve.await else {
                break;
            };
            admission = admit(&mut incoming, Some(room));
            self.seller.room.store(room, Ordering::SeqCst);
        }
        let admission = match admission.and_then(|a| a.ok_or_else(SellerError::not_ready)) {
            Ok(admission) => admission,
            Err(e) => {
                buyer.state().deal = previous;
                return error_response(e);
            }
        };
        let (head, answer) = oneshot::channel();
        let runtime = self.clone();
        // Ownership transfers before the first miner await. A connection drop
        // while waiting for headers cannot cancel an already admitted request.
        tokio::spawn(async move {
            let response = runtime.start_inference(admission, protected).await;
            // The body went to the miner with the request's head.
            drop(reservation);
            let _ = head.send(response);
        });
        answer
            .await
            .unwrap_or_else(|_| error_response(SellerError::not_ready()))
    }

    /// P9, X6.2: `key` is the buyer's key of an open deal or of a protected receipt still kept.
    fn knows_buyer(&self, key: &[u8; 32]) -> bool {
        let readers = self.readers.lock().unwrap_or_else(|e| e.into_inner());
        readers.contains(key) || self.seller.has_buyer(key)
    }

    /// P9: a connection without a purchase among the candidates gives way. A deal that is over and
    /// whose answers the miner has ended is no purchase any more.
    fn give_way(&self, among: impl Fn(&Buyer) -> bool) -> bool {
        self.buyers.give_way(|buyer| {
            let deal = buyer.state().deal;
            deal.is_none_or(|deal| self.seller.deal_over(&deal)) && among(buyer)
        })
    }

    /// T §10.6: the buyer sockets that `slots.connections` and the free descriptors allow.
    fn buyer_budget(&self) -> usize {
        self.seller.connection_budget().min(buyer_descriptors(
            descriptor_limit(),
            self.descriptors_at_serve.load(Ordering::SeqCst),
        ))
    }

    /// T §10.6: holds one buyer socket, from accept and before its TLS
    /// handshake, until the returned value is dropped at its close. Without
    /// room another connection gives way (P9); `None` when none can.
    fn hold_buyer(&self) -> Option<Held> {
        let budget = self.buyer_budget();
        let held = self.buyers.hold(budget, None);
        held.or_else(|| {
            let room = budget > 0 && self.give_way(|_| true);
            room.then(|| self.buyers.hold(budget, None)).flatten()
        })
    }

    /// X6.2: the provider connection of a qualification made for `deal` counts beside the buyer
    /// connections until the returned value is dropped; `None` without room.
    fn hold_route(&self, deal: [u8; 64]) -> Option<Held> {
        self.buyers.hold(self.buyer_budget(), Some(deal))
    }

    /// T §10.6: reserves the buffer of `request`'s body, its declared length
    /// or else the bound of its path, within `body_budget`. Without room, a
    /// connection that holds a buffer, has no purchase and has sent no
    /// byte since `buyer` came gives way (P9); `None` when there is none.
    async fn reserve_body(
        &self,
        request: &Request<Incoming>,
        buyer: &Arc<Buyer>,
    ) -> Option<BodyReservation> {
        let bound = match request.uri().path() {
            // GOSH Sandbox Security Protocol S4: 2 MiB on the X6 paths.
            "/v1/sandbox/qualify" | "/v1/sandbox/receipt" => {
                sandbox_records::protected::PACKAGE_BOUND
            }
            _ => REQUEST_BODY,
        };
        let bytes = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<usize>().ok())
            .map_or(bound, |length| length.min(bound));
        let since = buyer.state().since;
        loop {
            let freed = self.buyers.freed.notified();
            let budget = self.seller.body_budget();
            let reserved =
                self.seller
                    .bodies
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                        used.checked_add(bytes).filter(|total| *total <= budget)
                    });
            if reserved.is_ok() {
                buyer.state().body = true;
                return Some(BodyReservation {
                    bytes,
                    bodies: self.seller.bodies.clone(),
                    buyer: buyer.clone(),
                });
            }
            let silent =
                |other: &Buyer| other.state().body && other.last.load(Ordering::SeqCst) < since;
            if bytes > budget || !self.give_way(silent) {
                return None;
            }
            freed.await;
        }
    }

    async fn start_inference(
        self: Arc<Self>,
        mut admission: Admission,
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
        if (self.seller.sealing() && !self.save_state().await)
            || delivery_guard.as_ref().is_some_and(|current| !current())
        {
            self.seller.head_answered(&admission.profile);
            self.seller.refused_before_admission(&admission);
            return error_response(SellerError::not_ready());
        }
        let upstream = self.miner.post("http://miner/v1/infer").query(&[
            ("profile", admission.profile.clone()),
            ("model", admission.model.clone()),
            ("context", hex::encode(admission.context)),
            ("stream", admission.stream.to_string()),
            ("cache_long_s", admission.sale.cache_long_s().to_string()),
        ]);
        // T §10.6: what the deal sells, by which the core counts the answer.
        let upstream = upstream
            .header(
                "tee-rates",
                hex::encode(tee_market_api::Encode::to_bytes(&admission.sale.rates)),
            )
            .header(
                "tee-offer-text",
                base64::engine::general_purpose::STANDARD.encode(&admission.offer_text),
            );
        let upstream = match &admission.operation {
            None => upstream.header(http::header::CONTENT_TYPE, "application/json"),
            Some((path, content_type)) => upstream
                .query(&[("operation", path)])
                .header(http::header::CONTENT_TYPE, content_type),
        };
        // X6: the private headers of a protected request.
        let upstream = match &protected {
            None => upstream,
            Some((qualification, _)) => upstream
                .header("tee-qualification", hex::encode(qualification))
                .header("tee-native-request", admission.n.to_string()),
        };
        let protected = protected.map(|(_, buyer)| buyer);
        let upstream = upstream.body(std::mem::take(&mut admission.body)).send();
        let (deal, context) = (admission.deal, admission.context);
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
                let unknown = !error.is_connect();
                if !unknown {
                    let _ = self.seller.finish(&admission, None, false, None);
                }
                let control = self.clone();
                tokio::spawn(async move {
                    let _ = control.refresh_status().await;
                    control.wake.notify_one();
                    if unknown {
                        // T §10.6: the miner ends it now; without its answer it is asked again.
                        while !control.end_request(context).await {}
                        control.seller.unknown_result(&admission);
                        let _ = control.refresh_status().await;
                        control.wake.notify_one();
                    }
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
        let request_id = miner_request_id(&response);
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
                match stream.next().await {
                    Some(Ok(bytes)) => {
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
                            let length = u32::try_from(bytes.len()).ok();
                            let capacity = delivery_capacity.clone();
                            // The answer of an operation has any size: it waits for its reader,
                            // who gives the room back also when he leaves.
                            let permit = match (length, &admission.operation) {
                                (Some(length), Some(_)) => {
                                    capacity.acquire_many_owned(length).await.ok()
                                }
                                (Some(length), None) => {
                                    capacity.try_acquire_many_owned(length).ok()
                                }
                                (None, _) => None,
                            };
                            match permit {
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
                    None => {
                        ended = true;
                        break;
                    }
                    Some(Err(_)) => {
                        let _ = sender.send(Err(std::io::Error::other("miner response broke off")));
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
                    // the event view.
                    let mut read = runtime.receipt(&admission, id, protected.is_some()).await;
                    if read.as_ref().is_err_and(|error| error.status == 503) {
                        read = runtime.receipt(&admission, id, protected.is_some()).await;
                    }
                    let certificate = match &read {
                        Ok((Some(certificate), false, ..))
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
            // P12: the invoice of a closing deal waits for no buyer.
            if buyer_live {
                tokio::select! {
                    // T section 10.6: the answer is fully delivered, so the
                    // request no longer runs and its slot is free for the next
                    // request of the deal; its receipt and money follow below.
                    () = delivered.notified() => if ended {
                        runtime.seller.delivered(&admission);
                    },
                    () = runtime.viewed(|seller| seller.deal_closing(&deal)) => {}
                }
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
                Ok((certificate, false, None, false))
            };
            // M P14/P10: an admitted refusal without its original valid
            // refusal certificate cannot resolve financial exposure.
            let result = result.and_then(|(certificate, certified, receipt, incomplete)| {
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
                Ok((certificate, certified, receipt, incomplete))
            });
            // M P10: a receipt that cannot be read is an unknown outcome.
            let known = result.is_ok();
            let (certificate, certified, receipt, incomplete) =
                result.unwrap_or((None, false, None, false));
            let refused = request_id.is_none()
                && status == http::StatusCode::SERVICE_UNAVAILABLE
                && strict_json(&direct).is_ok_and(|v| v["error"]["code"] == "not_ready");
            if certificate.is_none() && refused {
                // M P10, T §10.6 step 2: the receipt-free `503 not_ready`.
                runtime.seller.refused_before_admission(&admission);
            } else if certificate.is_none() && !known && !runtime.seller.deal_over(&deal) {
                // M P10: a missing reply is not evidence of non-execution, so
                // the claim, its exposure and its receipt stay. The miner
                // answers a receipt read once the request ended (T §10.7).
                runtime.seller.unknown_result(&admission);
            } else if certificate.is_none() && protected.is_none() {
                let _ = runtime.seller.finish(&admission, None, false, None);
                // T section 10.7: a receipt without a certificate keeps nothing.
                runtime
                    .deletes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .extend(request_id);
            } else {
                runtime
                    .completions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back(Completion {
                        completed_ms: runtime.clock.now_ms(),
                        admission,
                        certificate,
                        certified,
                        receipt,
                        request_id,
                        protected,
                        incomplete,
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
                authority: evidence::Authority::Current {
                    profile: Arc::new(profile),
                    time,
                },
            });
        }
        #[cfg(test)]
        if let Some(facts) = self.test_facts.lock().unwrap().clone() {
            let sold = self.seller.deal_protected_profile(deal);
            return sold
                .is_none_or(|profile| profile == facts.tee_profile_sha256)
                .then_some(facts);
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
    /// the `Tee-Evidence-Sig` is verified before any admission, forwarding or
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
            // X6, X6.2: a qualification challenge is used once, and its live
            // qualification holds a place in the connection budget.
            self.qualifications
                .claim(deal, request.challenge, connection, || {
                    self.hold_route(deal)
                })?;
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
            // X6.2: the core's route lives as long as this one connection.
            let route = unix_client(self.miner_socket.clone())
                .map_err(|_| SellerError::not_ready())?
                .pool_idle_timeout(None)
                .build()
                .map_err(|_| SellerError::not_ready())?;
            let response = route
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
                self.qualifications.insert(
                    hash,
                    evidence::Qualified {
                        made: (deal, binding),
                        connection: connection.clone(),
                        route: Some(route),
                        profile: current.tee_profile_sha256,
                        registration: current.registration_sha256,
                        authority: current.authority,
                        valid_until,
                    },
                );
            }
            return json(status, answer);
        }
        let request = evidence::receipt_request(body).ok_or_else(SellerError::malformed)?;
        let absent = || SellerError::new(404, "not_found");
        let (id, acked) = match self.dispatch.lock().await.get(&(deal, request.n)) {
            Some(pending) if pending.protected.is_some() => (pending.id.clone(), pending.acked),
            // X6: the evidence of an admitted request is still to come.
            None if self.seller.request_pending(&deal, request.n) => {
                return Err(SellerError::not_ready());
            }
            _ => return Err(absent()),
        };
        if id.is_empty() {
            // X6.2: released evidence; only an identical acknowledgement
            // is answered.
            return match request.ack_sha256 {
                Some(ack) if Some(ack) == acked => json(200, b"{}".to_vec()),
                Some(_) => Err(SellerError::malformed()),
                None => Err(absent()),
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

    /// The miner answers the receipt when the request ends (T section 10.7).
    /// A read that ends without a complete answer is repeated at the next read
    /// of the event view (P10) while the deal lasts; the miner keeps the
    /// receipt until then.
    async fn receipt_read(
        &self,
        admission: &Admission,
        id: &str,
        protected: bool,
    ) -> Result<ReceiptRead, SellerError> {
        loop {
            match self.receipt(admission, id, protected).await {
                Err(e) if e.status == 503 && !self.seller.deal_over(&admission.deal) => {
                    self.chain_read.notified().await
                }
                read => break read,
            }
        }
    }

    async fn receipt(
        &self,
        admission: &Admission,
        id: &str,
        protected: bool,
    ) -> Result<ReceiptRead, SellerError> {
        decode_hex::<16>(id)?;
        let response = self
            .miner
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .map_err(|_| SellerError::not_ready())?;
        if unanswered(response.status()) {
            return Err(SellerError::not_ready());
        }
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
        let (envelope, incomplete) =
            match evidence::handoff(&body).ok_or_else(SellerError::malformed)? {
                // An ordinary record of a protected request is the core's busy
                // refusal (T §10.6, step 2): it has no package either.
                Handoff::Ordinary => (strict_json(&body)?, true),
                Handoff::Complete { envelope, .. } => (envelope, false),
                Handoff::Incomplete { envelope } => (envelope, true),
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
            incomplete,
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

pub(crate) fn finish_history(
    events: &mut Vec<Event>,
    ids: &mut HashSet<Vec<u8>>,
    calls: Vec<Event>,
) {
    keep_once(events, ids, calls);
    // P1, P19: books, streams and the wallet can enter the view at
    // different reads. Replay their union in native order, once per id.
    if events.iter().all(|event| !event.chain_order.is_empty()) {
        events.sort_by(|a, b| a.chain_order.cmp(&b.chain_order));
    } else {
        events.sort_by_key(|event| event.block_time);
    }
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

/// K4: opens the selections of the verifier, with the next read of the event view if the network has
/// not given a code yet.
async fn open_selection(seller: &Shared, chain: &dyn Chain) {
    let verifier = seller.identities.verifier;
    for (selected, current) in seller.unopened() {
        let code = match current {
            true => chain.selected_code(verifier, selected).await,
            false => chain.earlier_code(selected).await,
        };
        if let Some(code) = code {
            seller.verifier_executable(&code);
        }
    }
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
                | crate::daughter_chain::CODE_SELECTED
                | crate::daughter_chain::ACCOUNT_INIT
                | "tee.params.market"
                | "tee.registration_v2"
                | "tee.book.created"
                | "tee.stream.deployed"
                | "tee.stream.extended"
                | "tee.stream.funded"
                | "tee.stream.ended"
                | "tee.offer.stored"
                | "tee.offer.deleted"
        )
    });
    let age = chain.newest_block_age();
    let _ = view.apply_read_update(read, needed.cloned().collect(), clock, age);
    // K4: a release view goes out once the policy of the verifier is open.
    open_selection(view, chain).await;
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
/// P1: one authenticated tool-data value carries the immutable ID and replaceable key.
fn wallet_id(data: &[u8], chain: &dyn Chain) -> Option<[u8; 32]> {
    let (id, secret) = data.split_at_checked(32)?;
    let id = id.try_into().ok()?;
    chain.wallet_public_key(secret).ok()?;
    chain.wallet_address(&id);
    Some(id)
}

/// P1: the stable ID of the seller's tool data `seller/wallet`, once the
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
    wallet_id(&wallet, chain)
}

/// P1, T §6.1: the public key of `wallet` before the first body. `None` at a
/// start without a restored slot, where the miner answers `503 not_ready`,
/// and at a restored slot without `seller/wallet` (`404`). Without an answer
/// the wallet is unknown, not absent (P17): it is read again, and no body is
/// sent before.
async fn restored_wallet(
    miner: &reqwest::Client,
    chain: &dyn Chain,
) -> Result<Option<[u8; 32]>, String> {
    let unknown = "seller wallet unknown";
    let (status, wallet) = start_answer(miner, "http://miner/v1/tool/data/wallet").await;
    match status {
        http::StatusCode::SERVICE_UNAVAILABLE | http::StatusCode::NOT_FOUND => return Ok(None),
        status if !status.is_success() => return Err(unknown.into()),
        _ => {}
    }
    wallet_id(&wallet, chain)
        .map(Some)
        .ok_or_else(|| unknown.into())
}

/// P1: the miner's answer to a read at the start, asked again while there is none: no connection,
/// a broken body, `429`, or a `5xx` other than the miner's own `503 not_ready`.
async fn start_answer(
    miner: &reqwest::Client,
    url: &str,
) -> (http::StatusCode, Zeroizing<Vec<u8>>) {
    let mut pause = 0;
    loop {
        if let Ok(response) = miner.get(url).send().await {
            let status = response.status();
            if let Ok(body) = response.bytes().await {
                let body = Zeroizing::new(body.to_vec());
                let not_ready = status == http::StatusCode::SERVICE_UNAVAILABLE
                    && strict_json(&body).is_ok_and(|v| v["error"]["code"] == "not_ready");
                if not_ready || !unanswered(status) {
                    return (status, body);
                }
            }
        }
        start_pause(&mut pause, url).await;
    }
}

/// T §10.6: the id of the request's receipt.
fn miner_request_id(response: &reqwest::Response) -> Option<String> {
    let id = response.headers().get("miner-request-id")?;
    id.to_str().ok().map(str::to_owned)
}

/// An answer that leaves the outcome of the request unknown.
fn unanswered(status: http::StatusCode) -> bool {
    status == http::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// `TEE_Market.md` §5.8: a pause of 1 s, each further one in a row 1 s longer.
async fn start_pause(pause: &mut u64, call: &str) {
    *pause += 1;
    println!("the seller start waits for the miner's answer to {call}, try {pause}");
    tokio::time::sleep(Duration::from_secs(*pause)).await;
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

/// The miner and its socket are only on Linux.
#[cfg(not(unix))]
fn unix_client(_: PathBuf) -> Result<reqwest::ClientBuilder, String> {
    Err("the miner's socket is only on Unix".into())
}

#[cfg(unix)]
fn unix_client(miner_socket: PathBuf) -> Result<reqwest::ClientBuilder, String> {
    Ok(reqwest::Client::builder()
        .unix_socket(miner_socket)
        .no_proxy()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none()))
}

pub(crate) fn miner_client(miner_socket: PathBuf) -> Result<reqwest::Client, String> {
    unix_client(miner_socket)?
        .build()
        .map_err(|_| "cannot construct miner Unix client".into())
}

/// T §10.12: `{"tls":"<hex32>","unsent":[…]}`, this seller program's own
/// format.
async fn put_state(
    miner: &reqwest::Client,
    tls: &TlsIdentity,
    state: &Value,
    room: usize,
) -> Result<(), SellerError> {
    let mut body = Zeroizing::new(b"{\"tls\":\"".to_vec());
    let key = Zeroizing::new(tls.key.to_bytes());
    body.extend_from_slice(Zeroizing::new(hex::encode(key.as_slice())).as_bytes());
    body.push(b'"');
    // JSON whitespace occupies real slot bytes. The two arrays share
    // this space as admissions become certificates and acquire nonces.
    let reserved = body.len() + br#","unsent":[],"admissions":[]"#.len() + room;
    for (name, value) in state.as_object().ok_or_else(SellerError::malformed)? {
        body.push(b',');
        serde_json::to_writer(&mut *body, name).map_err(|_| SellerError::malformed())?;
        body.push(b':');
        serde_json::to_writer(&mut *body, value).map_err(|_| SellerError::malformed())?;
    }
    let length = body.len().max(reserved);
    body.resize(length, b' ');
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

/// P9: the buyer connections held now. Time closes none of them; `give_way`
/// closes one when another needs its place or its buffer.
#[derive(Default)]
struct Buyers {
    /// The number of the last event of any connection: an order, not a clock.
    order: AtomicU64,
    held: Mutex<BTreeMap<u64, Arc<Buyer>>>,
    /// A body buffer became free.
    freed: Notify,
}
/// One held buyer connection.
struct Buyer {
    id: u64,
    buyers: Arc<Buyers>,
    /// The order of the last byte that came from it.
    last: AtomicU64,
    state: Mutex<BuyerState>,
    close: Notify,
}
#[derive(Default)]
struct BuyerState {
    /// The order at which it came or its last answer was written.
    since: u64,
    /// The last admitted deal keeps its connection between requests (P9).
    deal: Option<[u8; 64]>,
    /// It holds a body buffer.
    body: bool,
    /// The answer's body ended; its last bytes are still being written.
    ended: bool,
}
impl Buyers {
    #[cfg(test)]
    fn taken(&self) -> usize {
        self.held().len()
    }
    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Arc<Buyer>>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn next(&self) -> u64 {
        self.order.fetch_add(1, Ordering::SeqCst) + 1
    }
    /// One more, for `deal` if it is made for one; `None` with `budget` held.
    fn hold(self: &Arc<Self>, budget: usize, deal: Option<[u8; 64]>) -> Option<Held> {
        let mut held = self.held();
        if held.len() >= budget {
            return None;
        }
        let id = self.next();
        let buyer = Arc::new(Buyer {
            id,
            buyers: self.clone(),
            last: AtomicU64::new(id),
            state: Mutex::new(BuyerState {
                since: id,
                deal,
                ..BuyerState::default()
            }),
            close: Notify::new(),
        });
        held.insert(id, buyer.clone());
        Some(Held(buyer))
    }
    /// P9: only the longest silent connection among the candidates gives way.
    fn give_way(&self, among: impl Fn(&Buyer) -> bool) -> bool {
        let mut held = self.held();
        let chosen = held
            .values()
            .filter(|buyer| among(buyer))
            .min_by_key(|buyer| buyer.last.load(Ordering::SeqCst))
            .map(|buyer| buyer.id);
        let Some(buyer) = chosen.and_then(|id| held.remove(&id)) else {
            return false;
        };
        buyer.close.notify_one();
        true
    }
}
impl Buyer {
    fn state(&self) -> std::sync::MutexGuard<'_, BuyerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn heard(&self) {
        self.last.store(self.buyers.next(), Ordering::SeqCst);
    }
    /// A request head came, perhaps before the last bytes of the previous answer were written.
    fn asked(&self) {
        self.state().ended = false;
    }
    /// Protect admission against displacement. Restore the last purchase on refusal.
    fn keep(&self, deal: [u8; 64]) -> Option<Option<[u8; 64]>> {
        self.buyers
            .held()
            .get(&self.id)
            .map(|_| self.state().deal.replace(deal))
    }
}
/// T §10.6: a held buyer socket, released when it closes.
pub(crate) struct Held(Arc<Buyer>);
impl Drop for Held {
    fn drop(&mut self) {
        self.0.buyers.held().remove(&self.0.id);
    }
}
/// A response body that marks the response ended when it is done.
struct Ending {
    body: Body,
    buyer: Arc<Buyer>,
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
        self.buyer.state().ended = true;
    }
}
/// An accepted buyer connection.
pub(crate) type Connection = evidence::Connection<tokio_rustls::server::TlsStream<ProgressIo>>;
/// The socket of a buyer connection, below its TLS.
pub(crate) struct ProgressIo {
    stream: TcpStream,
    buyer: Arc<Buyer>,
}
impl AsyncRead for ProgressIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(context, buffer);
        if buffer.filled().len() > before {
            self.buyer.heard();
        }
        result
    }
}
impl AsyncWrite for ProgressIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, bytes)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(context);
        // hyper flushes the stream after writing out its buffer; an ended
        // response is then written.
        if matches!(result, Poll::Ready(Ok(()))) {
            let mut state = self.buyer.state();
            if state.ended {
                state.ended = false;
                state.since = self.buyer.buyers.next();
            }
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

/// Whether an accept failed for want of a descriptor, buffer or memory.
fn wants_resource(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// P9: after an accept error of that connection only, the next accept follows
/// at once; after one for want of a descriptor, buffer or memory, it follows
/// the end of an open connection.
async fn after_accept_error(
    error: &std::io::Error,
    connections: &mut JoinSet<()>,
    pause: &mut u64,
) {
    if !wants_resource(error) {
        // ECONNABORTED, ECONNRESET, EPROTO, EPERM, EINTR and the like.
        return;
    }
    if connections.join_next().await.is_none() {
        *pause += 1;
        tokio::time::sleep(Duration::from_secs(*pause)).await;
    }
}

/// T §10.6: the reserved buffer of one buyer request body, released when the
/// body is no longer held.
struct BodyReservation {
    bytes: usize,
    bodies: Arc<AtomicUsize>,
    buyer: Arc<Buyer>,
}
impl Drop for BodyReservation {
    fn drop(&mut self) {
        self.bodies.fetch_sub(self.bytes, Ordering::SeqCst);
        self.buyer.state().body = false;
        self.buyer.buyers.freed.notify_waiters();
    }
}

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
#[cfg(not(unix))]
fn descriptor_limit() -> usize {
    usize::MAX
}
#[cfg(unix)]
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

/// X6.2: the qualifications of a buyer connection end with it.
struct QualifiedHere {
    runtime: Arc<Runtime>,
    connection: Connection,
}
impl Drop for QualifiedHere {
    fn drop(&mut self) {
        self.runtime.qualifications.close(&self.connection);
    }
}

/// Accepts the next buyer connection (P9) with Nagle's algorithm off, so each
/// event of a streamed response leaves when it is written instead of waiting
/// for the buyer's acknowledgement of the previous one. A socket that refuses
/// the option is served as it is. Without a listener no connection comes.
async fn accept_buyer(listener: Option<&TcpListener>) -> std::io::Result<TcpStream> {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    let (stream, _) = listener.accept().await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[cfg(test)]
#[tokio::test]
async fn a_buyer_connection_is_accepted_with_nagle_off() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted, buyer) =
        tokio::join!(accept_buyer(Some(&listener)), TcpStream::connect(address));
    buyer.unwrap();
    assert!(accepted.unwrap().nodelay().unwrap());
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn an_accept_error_waits_only_for_a_resource_and_then_for_a_connection_to_end() {
    let (_end, ended) = tokio::sync::oneshot::channel::<()>();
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
        let started = tokio::time::Instant::now();
        after_accept_error(
            &std::io::Error::from_raw_os_error(code),
            &mut connections,
            &mut 0,
        )
        .await;
        assert_eq!(
            tokio::time::Instant::now(),
            started,
            "a per-connection error waited"
        );
    }
    assert_eq!(connections.len(), 1);
    // Want of a descriptor, a buffer or memory: each waits for the end of a connection.
    let mut accept_pause = 0;
    for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
        let (end, ended) = tokio::sync::oneshot::channel::<()>();
        let mut connections = JoinSet::new();
        connections.spawn(async move {
            let _ = ended.await;
        });
        let error = std::io::Error::from_raw_os_error(code);
        let mut wait = Box::pin(after_accept_error(
            &error,
            &mut connections,
            &mut accept_pause,
        ));
        assert!(
            tokio::time::timeout(Duration::from_secs(3600), wait.as_mut())
                .await
                .is_err(),
            "a resource error did not wait for a connection to end: {error}"
        );
        end.send(()).unwrap();
        wait.await;
        assert!(connections.is_empty());
    }
    let error = std::io::Error::from_raw_os_error(libc::EMFILE);
    let start = tokio::time::Instant::now();
    for _ in 0..3 {
        after_accept_error(&error, &mut JoinSet::new(), &mut accept_pause).await;
    }
    assert!(start.elapsed() >= Duration::from_secs(6));
}

#[cfg(test)]
#[test]
fn the_start_keeps_a_replayed_event_once() {
    let event = |id: u8| Event {
        chain_order: String::new(),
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
            chain_order: String::new(),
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
