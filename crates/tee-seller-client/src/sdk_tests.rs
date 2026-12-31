//! The seller SDK against a scripted operator API that serves the verifier's synthetic SNP
//! evidence and a captured Turin replay and a scripted chain (T §§9, 14; P2; GOSH Sandbox §1).
use crate::sdk::*;
use crate::{run_observed, Answer, CollateralInput, Failure, OperatorApi, Seller, Vendor};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem};
use http::Method;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tee_market_api::Encode as _;
use tee_miner_provider_api::seller_config::PairRates;
use tee_miner_verifier as verifier;
use tee_miner_verifier::{Collateral, EvidenceEnvelope};
use tee_seller::{address, Chain, ChainUpdate, Event, WalletCall};
use zeroize::Zeroizing;

#[allow(dead_code)]
#[path = "../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod snp;

#[path = "mining_tests.rs"]
mod mining;

/// The price list of the test offer.
fn listed() -> tee_market_api::Rates {
    let pair = tee_miner_provider_api::seller_config::PairRates::from([3, 2, 5]);
    pair.sale(4096, None).unwrap().rates
}

const RELEASE: [u8; 32] = [0x21; 32];
const NETWORK: [u8; 32] = [0x41; 32];
const WALLET: [u8; 64] = [0x51; 64];
const VERIFIER: [u8; 64] = [0x52; 64];
const ENDPOINT: &str = "https://a.example/v1";
const OTHER_ENDPOINT: &str = "https://b.example/v1";
const IP: &str = "203.0.113.7";

/// The miner's operator API: its keys, its owner binding, its secrets and its reports.
struct Miner {
    sign: SigningKey,
    kem: (
        <X25519HkdfSha256 as Kem>::PrivateKey,
        <X25519HkdfSha256 as Kem>::PublicKey,
    ),
    spki: [u8; 32],
    state: Mutex<MinerState>,
}

/// The answer of a secret request.
enum Next {
    /// Refused with this status.
    Refuse(u16),
    /// Accepted, and the answer is lost.
    LostAccepted,
    /// Not accepted, and the answer is lost.
    LostRefused,
    /// Accepted, and the answer never comes: the caller may drop the request.
    Hang,
    /// Refused with this status and code once a secret with a later sequence was accepted.
    Late(u16, &'static str),
}

#[derive(Default)]
struct MinerState {
    offline: bool,
    /// The SPKI the connection reports, when it differs from the manifest's.
    connection_spki: Option<[u8; 32]>,
    /// The answers of the status are lost.
    lost_status: bool,
    operator: Option<[u8; 32]>,
    binding: Value,
    last_seq: u64,
    config_seq: Option<u64>,
    wallet_seq: Option<u64>,
    /// Every operator request: its method and path.
    requests: Vec<(Method, String)>,
    /// The accepted secrets: kind, target, seq and plaintext.
    secrets: Vec<(String, String, u64, Vec<u8>)>,
    /// The answers of the next secret requests.
    answers: VecDeque<Next>,
    /// The refusals of the next attest requests after the binding.
    attest_refusals: VecDeque<(u16, &'static str)>,
    status_extra: Value,
    /// The seller wallet key the measured seller published in the manifest.
    seller_wallet: Option<[u8; 32]>,
    seller_signer: Option<[u8; 32]>,
}

impl Miner {
    fn new() -> Self {
        Self {
            sign: SigningKey::generate(&mut OsRng),
            kem: X25519HkdfSha256::gen_keypair(&mut OsRng),
            spki: [0x77; 32],
            state: Mutex::default(),
        }
    }
    fn state(&self) -> std::sync::MutexGuard<'_, MinerState> {
        self.state.lock().unwrap()
    }
    fn manifest(&self) -> Vec<u8> {
        use hpke::Serializable;
        let (operator, wallet, signer) = {
            let state = self.state();
            (
                state.operator.map(hex::encode),
                state.seller_wallet,
                state.seller_signer,
            )
        };
        let seller = match wallet {
            Some(key) => {
                json!({"wallet_ed25519":hex::encode(signer.unwrap_or_else(wallet_key)),"wallet_id":hex::encode(key)})
            }
            None => json!({}),
        };
        serde_json::to_vec(&json!({"kem":hex::encode(self.kem.1.to_bytes()),
            "operator":operator,"sign":hex::encode(self.sign.verifying_key().to_bytes()),
            "tls_spki_sha256":hex::encode(self.spki),"tools":{"seller":seller},"v":2}))
        .unwrap()
    }
    fn status(&self) -> Value {
        let state = self.state();
        let mut status = json!({"v":1,"last_seq":state.last_seq,
            "bootstrap_nonce":hex::encode([0x33; 32]),
            "owner_binding":state.binding,
            "tool_data":{"seller":{"config":state.config_seq,"wallet":state.wallet_seq}}});
        for (name, value) in state.status_extra.as_object().into_iter().flatten() {
            status[name] = value.clone();
        }
        status
    }
    /// The accepted secrets of `target`, decrypted.
    fn secrets(&self, target: &str) -> Vec<(u64, Vec<u8>)> {
        let state = self.state();
        let of = state.secrets.iter().filter(|s| s.1 == target);
        of.map(|s| (s.2, s.3.clone())).collect()
    }
    fn configs(&self) -> Vec<Value> {
        let configs = self.secrets("seller/config");
        configs
            .iter()
            .map(|(_, c)| serde_json::from_slice(c).unwrap())
            .collect()
    }
    fn bind(&self, request: &Value) -> Value {
        let digest = digest(request);
        let mut proof = request.clone();
        proof["binding_hash"] = json!(hex::encode(digest));
        proof["miner_sig"] = json!(hex::encode(self.sign.sign(&digest).to_bytes()));
        let owner = hex::decode(request["owner_pubkey"].as_str().unwrap()).unwrap();
        let mut state = self.state();
        state.operator = Some(owner.try_into().unwrap());
        state.binding = proof.clone();
        json!({"owner_binding":proof})
    }
    fn secret(&self, request: &Value) -> Option<u16> {
        let next = self.state().answers.pop_front();
        match next {
            Some(Next::Refuse(status)) => return Some(status),
            Some(Next::LostRefused) => return None,
            _ => {}
        }
        let mut state = self.state();
        let seq = request["seq"].as_u64().unwrap();
        assert!(seq > state.last_seq, "a secret sequence is never reused");
        let enc = hex::decode(request["enc"].as_str().unwrap()).unwrap();
        let ct = STANDARD.decode(request["ct"].as_str().unwrap()).unwrap();
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).unwrap();
        let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &hpke::OpModeR::Base,
            &self.kem.0,
            &enc,
            b"tee-miner/v1/secret",
        )
        .unwrap();
        let plaintext = receiver.open(&ct, b"").unwrap();
        let (kind, target) = (
            request["kind"].as_str().unwrap(),
            request["target"].as_str().unwrap(),
        );
        state.last_seq = seq;
        match target {
            "seller/config" => state.config_seq = Some(seq),
            "seller/wallet" => {
                state.wallet_seq = Some(seq);
                state.seller_wallet = Some(plaintext[..32].try_into().unwrap());
                state.seller_signer =
                    Some(plaintext[32..].try_into().unwrap_or_else(|_| wallet_key()));
            }
            _ => {}
        }
        state
            .secrets
            .push((kind.into(), target.into(), seq, plaintext));
        match next {
            Some(Next::LostAccepted) => None,
            Some(Next::Hang) => Some(0),
            _ => Some(200),
        }
    }
}

fn digest(binding: &Value) -> [u8; 32] {
    let mut bytes = b"tee-miner/v1/owner-binding\0\x01".to_vec();
    for value in [
        &binding["network"],
        &binding["owner_contract"]["dapp_id"],
        &binding["owner_contract"]["account_id"],
        &binding["owner_pubkey"],
        &binding["miner_pubkey"],
        &binding["nonce"],
    ] {
        bytes.extend(hex::decode(value.as_str().unwrap()).unwrap());
    }
    Sha256::digest(bytes).into()
}

#[async_trait]
impl OperatorApi for Miner {
    async fn request(
        &self,
        _: SocketAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        self.state()
            .requests
            .push((method.clone(), path.to_owned()));
        if self.state().offline {
            return Err("connection failed".into());
        }
        let spki_sha256 = Some(self.state().connection_spki.unwrap_or(self.spki));
        let ok = |body: Value| Answer {
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
            spki_sha256,
        };
        match path {
            "/v1/status" if self.state().lost_status => Err("the status broke off".into()),
            "/v1/status" => Ok(ok(self.status())),
            "/v1/attest" => {
                let mut state = self.state();
                let refusal = state.operator.and(state.attest_refusals.front().copied());
                if let Some((status, code)) = refusal {
                    state.attest_refusals.pop_front();
                    return Ok(Answer {
                        status,
                        body: json!({"error":{"code":code}}).to_string().into_bytes(),
                        spki_sha256,
                    });
                }
                drop(state);
                let nonce = hex::decode(body.unwrap()["nonce"].as_str().unwrap()).unwrap();
                let nonce = nonce.try_into().unwrap();
                let evidence = snp::evidence(nonce, self.manifest(), snp::ReportCase::Good);
                Ok(ok(serde_json::to_value(evidence).unwrap()))
            }
            "/v1/operator" => Ok(ok(self.bind(body.unwrap()))),
            "/v1/secrets" if matches!(self.state().answers.front(), Some(Next::Late(..))) => {
                let Some(Next::Late(status, code)) = self.state().answers.pop_front() else {
                    unreachable!()
                };
                let seq = body.unwrap()["seq"].as_u64().unwrap();
                while self.state().last_seq <= seq {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Ok(Answer {
                    status,
                    body: json!({"error":{"code":code}}).to_string().into_bytes(),
                    spki_sha256,
                })
            }
            "/v1/secrets" => match self.secret(body.unwrap()) {
                Some(200) => Ok(ok(json!({}))),
                Some(0) => std::future::pending().await,
                Some(status) => Ok(Answer {
                    status,
                    body: br#"{"error":{"code":"malformed"}}"#.to_vec(),
                    spki_sha256,
                }),
                None => Err("the connection broke off".into()),
            },
            _ => unreachable!(),
        }
    }
}

/// The chain: the updates the test feeds and the wallet's sends.
struct Feed {
    block_time_ms: u64,
    updates: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<Event>>>,
    feed: tokio::sync::mpsc::UnboundedSender<Vec<Event>>,
    sends: Mutex<Vec<(u64, WalletCall)>>,
    /// K1: the wallet address the adapter derives from the wallet key; `None` derives none.
    address: Mutex<Option<[u8; 64]>>,
    authority: Mutex<Option<[u8; 32]>>,
    balance: Mutex<Option<u128>>,
    send_wait: Mutex<Option<Arc<tokio::sync::Notify>>>,
    send_error: Mutex<Option<tee_seller::SendError>>,
    advance: std::sync::atomic::AtomicU64,
    queue_seen: tokio::sync::Notify,
    queue_refusal: Mutex<Option<String>>,
    /// The seller's Sandbox service has no account yet.
    no_service: std::sync::atomic::AtomicBool,
    /// The next reads that fail.
    failing: std::sync::atomic::AtomicU64,
    /// The pace that the client asked for last.
    waiting: std::sync::atomic::AtomicBool,
    /// A part of the history is missing.
    incomplete: std::sync::atomic::AtomicBool,
    /// The reads of the Wallet so far, and the one that is refused.
    bindings: std::sync::atomic::AtomicU64,
    refused_binding: std::sync::atomic::AtomicU64,
}

impl Feed {
    fn new() -> Arc<Self> {
        Self::at(snp::NOW)
    }

    fn at(seconds: u64) -> Arc<Self> {
        let (feed, updates) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            block_time_ms: seconds * 1000,
            updates: tokio::sync::Mutex::new(updates),
            feed,
            sends: Mutex::default(),
            address: Mutex::default(),
            authority: Mutex::new(Some(wallet_key())),
            balance: Mutex::default(),
            send_wait: Mutex::default(),
            send_error: Mutex::default(),
            advance: Default::default(),
            queue_seen: tokio::sync::Notify::new(),
            queue_refusal: Mutex::default(),
            no_service: false.into(),
            failing: 0.into(),
            waiting: false.into(),
            incomplete: false.into(),
            bindings: 0.into(),
            refused_binding: 0.into(),
        })
    }
    fn push(&self, events: Vec<Event>) {
        self.feed.send(events).unwrap();
    }
    /// The nonce of the `n`-th send of `method`, once it went out.
    async fn sent(&self, method: &str, n: usize) -> (u64, WalletCall) {
        loop {
            let found = {
                let sends = self.sends.lock().unwrap();
                let of: Vec<_> = sends.iter().filter(|s| s.1.method == method).collect();
                of.get(n).map(|s| (s.0, s.1.clone()))
            };
            if let Some(found) = found {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
    fn count(&self, method: &str) -> usize {
        let sends = self.sends.lock().unwrap();
        sends.iter().filter(|s| s.1.method == method).count()
    }
}

#[async_trait]
impl Chain for Feed {
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.bindings.fetch_add(1, SeqCst) + 1 == self.refused_binding.load(SeqCst) {
            return Err("HTTP 429".into());
        }
        Ok(([0x77; 32], *self.authority.lock().unwrap()))
    }
    fn incomplete(&self) -> bool {
        self.incomplete.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn waiting_for_effect(&self, waiting: bool) {
        let order = std::sync::atomic::Ordering::SeqCst;
        self.waiting.store(waiting, order);
    }
    async fn never_ran(&self, wallet: &[u8; 64], nonce: u64, to: &[u8; 64]) -> bool {
        let sends = self.sends.lock().unwrap();
        let sent = sends.iter().any(|(n, call)| (*n, call.to) == (nonce, *to));
        assert!(*wallet == WALLET && sent);
        true
    }

    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        let seed = tee_seller::network::seed(wallet).map(|seed| *seed);
        seed.or_else(|_| wallet.try_into().map_err(|_| "a 32-byte key".into()))
    }
    fn wallet_address(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
        *self.address.lock().unwrap()
    }
    fn book_address(&self, _: &str, _: u64) -> Option<[u8; 64]> {
        Some([0x42; 64])
    }
    /// The seller wallet's balance; the verifier's funding is unknown.
    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        if wallet != WALLET {
            return None;
        }
        *self.balance.lock().unwrap()
    }
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
        assert_eq!(account, service);
        Ok(!self.no_service.load(std::sync::atomic::Ordering::SeqCst))
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.failing.load(SeqCst) > 0 {
            self.failing.fetch_sub(1, SeqCst);
            return Err("the Block Manager query failed".into());
        }
        let events = self.updates.lock().await.recv().await.ok_or("closed")?;
        Ok(ChainUpdate {
            events,
            block_time_ms: self.block_time_ms + self.advance.load(SeqCst),
        })
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        let sandbox = call.method == "sandbox.configure";
        let refuse = sandbox || call.method == "withdraw";
        let wait = sandbox
            .then(|| self.send_wait.lock().unwrap().take())
            .flatten();
        self.sends.lock().unwrap().push((nonce_ms, call));
        if let Some(wait) = wait {
            wait.notified().await;
        }
        let error = refuse
            .then(|| self.send_error.lock().unwrap().take())
            .flatten();
        error.map_or(Ok(()), Err)
    }

    async fn message_status(&self, node: &str, hash: &str) -> Option<String> {
        if (node, hash) == ("producer", "configure-message") {
            self.queue_seen.notify_one();
            return self.queue_refusal.lock().unwrap().clone();
        }
        None
    }
}

struct Synthetic;
#[async_trait]
impl Vendor for Synthetic {
    async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        Ok(snp::collateral())
    }
}

/// `Synthetic`, whose collateral is another one after the two checks of `connect` and the first
/// `config`.
#[derive(Default)]
struct Renewing(std::sync::atomic::AtomicU64);
#[async_trait]
impl Vendor for Renewing {
    async fn collateral(&self, _: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0..=2 => Ok(snp::collateral()),
            _ => Ok(renewed()),
        }
    }
}
fn renewed() -> Collateral {
    let Collateral::Snp(mut collateral) = snp::collateral() else {
        unreachable!()
    };
    collateral.crls_der.push(vec![0x30]);
    Collateral::Snp(collateral)
}

fn event(source: [u8; 64], name: &str, data: Value) -> Event {
    static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = ID.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Event {
        chain_order: String::new(),
        id: id.to_be_bytes().to_vec(),
        source,
        name: name.into(),
        data,
        block_time: snp::NOW,
    }
}

fn wallet_sent(nonce: u64) -> Event {
    event(
        WALLET,
        "tee.wallet.sent",
        json!({"nonce":nonce,"to":hex::encode(VERIFIER)}),
    )
}

fn release() -> NetworkRelease {
    NetworkRelease {
        network: NETWORK,
        market_package_vector: [0x61; 352].into(),
        service_package: [0x62; 32],
        order_package: [0x63; 32],
        order_selected_code_id: [0x64; 32],
        order_code_hash: [0x65; 32],
        order_descriptor_hash: [0x66; 32],
    }
}

fn wallet_key() -> [u8; 32] {
    [0x55; 32]
}

fn config(owner: &SigningKey, models: Value) -> Config {
    Config {
        seller: Seller {
            wallet: WALLET,
            wallet_key: Zeroizing::new(wallet_key().to_vec()),
            verifier: VERIFIER,
            releases: [0x5a; 64],
            nitro: [0x53; 64],
            operator: [0x54; 32],
            order: 7,
            models,
            address: Some(SocketAddr::new(IP.parse().unwrap(), 8700)),
            verifier_wasm: None,
        },
        network: NETWORK,
        owner: owner.clone(),
        policy: snp::policy(RELEASE),
        sandbox: Some(release()),
        restore: None,
        last_seq: 0,
        credentials: Default::default(),
        on_bound: None,
    }
}

async fn connect(
    miner: &Arc<Miner>,
    feed: &Arc<Feed>,
    owner: &SigningKey,
) -> Result<SellerClient, Error> {
    feed.push(Vec::new());
    // T §14: the owner keeps the binding proof of the miner it bound and restores with it.
    let mut config = config(owner, json!({}));
    let binding = miner.state().binding.clone();
    config.restore = Some(binding).filter(|binding| !binding.is_null());
    let vendor = Arc::new(Renewing::default());
    SellerClient::connect(config, feed.clone(), vendor, miner.clone()).await
}

async fn configs(miner: &Miner, n: usize) -> Vec<Value> {
    loop {
        let configs = miner.configs();
        if configs.len() >= n {
            return configs;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

fn sale(model: &str, endpoint: &str, prices: [u64; 3], slots: u32) -> SellOptions {
    SellOptions {
        model: model.into(),
        endpoint: endpoint.into(),
        rates: prices.into(),
        slots,
        context_length: None,
    }
}

fn pair(prices: [u64; 3], slots: u32) -> Value {
    json!({"rates":PairRates::from(prices),"deals":slots})
}

/// T §9.2, §14 steps 2-4, 6: a fresh miner is attested against the trusted policy and the
/// connection's leaf key, bound once to the owner and the seller wallet, its binding proof and
/// bound manifest verified, and then it gets the designated wallet with the next sequence.
#[tokio::test]
async fn connect_binds_a_fresh_miner_and_installs_the_wallet() {
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let owner = SigningKey::generate(&mut OsRng);
    let client = connect(&miner, &feed, &owner).await.unwrap();
    {
        let state = miner.state();
        let binds = state.requests.iter().filter(|r| r.1 == "/v1/operator");
        assert_eq!(binds.count(), 1);
        let dapp = &state.binding["owner_contract"]["dapp_id"];
        assert_eq!(*dapp, hex::encode(&WALLET[..32]));
        assert_eq!(state.binding["network"], hex::encode(NETWORK));
        assert_eq!(state.operator, Some(owner.verifying_key().to_bytes()));
    }
    assert_eq!(
        miner.secrets("seller/wallet"),
        [(1, [[0x77; 32], wallet_key()].concat())]
    );
    assert!(client.status().await.unwrap().owner_bound);
    assert!(!client.status().await.unwrap().sealed);
    miner.state().status_extra["sealed"] = json!(true);
    assert!(client.status().await.unwrap().sealed);
    miner.state().status_extra["sealed"] = json!(false);
    assert!(!client.status().await.unwrap().sealed);
}

/// T §9.2, §14 step 3: a miner another owner bound, a connection whose leaf key is not the
/// attested one and evidence outside the trusted policy are refused; nothing is bound and no
/// secret is sent.
#[tokio::test]
async fn connect_sends_nothing_to_a_foreign_or_unattested_miner() {
    let owner = SigningKey::generate(&mut OsRng);
    let foreign = Miner::new();
    foreign.state().operator = Some(SigningKey::generate(&mut OsRng).verifying_key().to_bytes());
    let other_spki = Miner::new();
    other_spki.state().connection_spki = Some([0x78; 32]);
    for miner in [foreign, other_spki] {
        let (miner, feed) = (Arc::new(miner), Feed::new());
        let refused = connect(&miner, &feed, &owner).await;
        assert!(
            matches!(refused, Err(Error::Identity(_))),
            "{:?}",
            refused.err()
        );
        let state = miner.state();
        assert!(state
            .requests
            .iter()
            .all(|r| r.1 != "/v1/operator" && r.1 != "/v1/secrets"));
    }
    // T §15: a policy without this measurement, and one without any, withhold the initial
    // appraisal, so no binding goes out either.
    for missing in [false, true] {
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        feed.push(Vec::new());
        let mut untrusted = config(&owner, json!({}));
        untrusted.policy = snp::policy([0x22; 32]);
        if missing {
            untrusted.policy.snp.uki.clear();
        } else {
            untrusted.policy.snp.uki[0].measurement = [0x43; 48];
        }
        let refused =
            SellerClient::connect(untrusted, feed, Arc::new(Synthetic), miner.clone()).await;
        assert!(matches!(refused, Err(Error::Identity(_))));
        let state = miner.state();
        assert!(state.binding.is_null() && state.operator.is_none());
        let sent = |path: &str| state.requests.iter().any(|request| request.1 == path);
        assert!(sent("/v1/attest") && !sent("/v1/operator") && !sent("/v1/secrets"));
    }
}

/// T §8.1, §14 step 3: after the attestation only the attested TLS key answers: an answer over a
/// connection with another key counts for nothing, and the secret it answered stays unresolved.
#[tokio::test]
async fn an_answer_of_another_tls_key_after_the_attestation_counts_for_nothing() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    client.status().await.unwrap();
    miner.state().connection_spki = Some([0x78; 32]);
    assert!(matches!(client.status().await, Err(Error::Identity(_))));
    let key = Some(Zeroizing::new("key".into()));
    let set = client.set_provider(ENDPOINT, key).await;
    assert!(matches!(set, Err(Error::Identity(_))), "{set:?}");
}

/// T §14 "After a restart": a miner already bound to this owner and wallet is not bound again,
/// keeps its wallet and continues the secret sequence after its `last_seq`.
#[tokio::test]
async fn connect_restores_a_bound_miner_without_binding_again() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    drop(connect(&miner, &feed, &owner).await.unwrap());
    miner.state().last_seq = 5;
    let feed = Feed::new();
    let client = connect(&miner, &feed, &owner).await.unwrap();
    let binds = miner
        .state()
        .requests
        .iter()
        .filter(|r| r.1 == "/v1/operator")
        .count();
    assert_eq!(binds, 1);
    assert_eq!(miner.secrets("seller/wallet").len(), 1);
    client
        .set_provider(ENDPOINT, Some(Zeroizing::new("key".into())))
        .await
        .unwrap();
    let grant = miner.secrets(ENDPOINT);
    assert_eq!(grant[0].0, 6);
    let grant: Value = serde_json::from_slice(&grant[0].1).unwrap();
    assert_eq!(grant, json!({"base_url":ENDPOINT,"api_key":"key"}));
    client.set_provider(ENDPOINT, None).await.unwrap();
    let revoked: Value = serde_json::from_slice(&miner.secrets(ENDPOINT)[1].1).unwrap();
    assert_eq!(revoked, json!({"base_url":ENDPOINT,"api_key":null}));
}

/// T §6.1, §14 "After a restart": a miner whose `last_seq` is lower than the last sequence the
/// owner sent holds an older sealed state, so its provider credentials, the wallet key and the
/// `config` go again, above every sequence sent before. A miner that kept its state gets neither
/// a credential nor the wallet key again.
#[tokio::test]
async fn connect_sends_the_secrets_again_to_a_miner_with_an_older_state() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    configs(&miner, 1).await;
    let key = || Some(Zeroizing::new("key".to_owned()));
    client.set_provider(ENDPOINT, key()).await.unwrap();
    client.set_provider(OTHER_ENDPOINT, None).await.unwrap();
    let last = client.status().await.unwrap().last_seq.unwrap();
    drop(client);
    let reconnect = || {
        let feed = Feed::new();
        feed.push(Vec::new());
        let mut config = config(&owner, json!({}));
        config.restore = Some(miner.state().binding.clone());
        config.last_seq = last;
        config.credentials = [(ENDPOINT.into(), key()), (OTHER_ENDPOINT.into(), None)].into();
        SellerClient::connect(config, feed, Arc::new(Synthetic), miner.clone())
    };
    let sent = || [ENDPOINT, OTHER_ENDPOINT, "seller/wallet"].map(|target| miner.secrets(target));
    let first = sent();
    // The state of the last secret, and one that later requests have advanced.
    for ahead in [0, 5] {
        miner.state().last_seq = last + ahead;
        drop(reconnect().await.unwrap());
        assert_eq!(sent(), first);
    }
    // The state before the last secret.
    miner.state().last_seq = last - 1;
    let configs_before = miner.configs().len();
    let client = reconnect().await.unwrap();
    for (now, first) in sent().iter().zip(&first) {
        let [(old, value), (seq, again)] = &now[..] else {
            panic!("{now:?}");
        };
        assert_eq!((old, value), (&first[0].0, again));
        assert!(*seq > last);
    }
    configs(&miner, configs_before + 1).await;
    assert!(miner.secrets("seller/config").last().unwrap().0 > last + 3);
    drop(client);
}

/// T §4: the owner's spelling of an endpoint is normalized before it is signed, in the grant and
/// in the `config`; one without a canonical form is refused and nothing is sent.
#[tokio::test]
async fn an_endpoint_is_normalized_before_it_is_signed() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let spelled = "https://A.example:443/v1/";
    let models = json!({"m0":{spelled:pair([1, 1, 1], 1)}});
    let (vendor, input) = (Arc::new(Synthetic), config(&owner, models));
    feed.push(Vec::new());
    let client = SellerClient::connect(input, feed, vendor, miner.clone())
        .await
        .unwrap();
    let kept = json!({ENDPOINT:pair([1, 1, 1], 1)});
    assert_eq!(configs(&miner, 1).await[0]["models"], json!({"m0":kept}));
    let key = || Some(Zeroizing::new("key".to_owned()));
    client.set_provider(spelled, key()).await.unwrap();
    let grant: Value = serde_json::from_slice(&miner.secrets(ENDPOINT)[0].1).unwrap();
    assert_eq!(grant, json!({"base_url":ENDPOINT,"api_key":"key"}));
    let sold = client.sell(sale("m1", spelled, [3, 2, 5], 4)).await;
    sold.unwrap();
    let models = || configs_now(&miner).last().unwrap()["models"].clone();
    assert_eq!(
        models(),
        json!({"m0":kept,"m1":{ENDPOINT:pair([3, 2, 5], 4)}})
    );
    client.withdraw("m1", spelled).await.unwrap();
    assert_eq!(models(), json!({"m0":kept}));
    let sent = miner.state().secrets.len();
    for refused in ["https://a.example/v1?x=1", "http://a.example/v1"] {
        let granted = client.set_provider(refused, key()).await;
        assert!(matches!(granted, Err(Error::Invalid(_))));
        let sold = client.sell(sale("m1", refused, [3, 2, 5], 4)).await;
        assert!(matches!(sold, Err(Error::Invalid(_))));
    }
    assert_eq!(miner.state().secrets.len(), sent);
}

/// P2, P8: each sale or withdrawal changes exactly its pair of one complete current `config`;
/// a sale before the first collateral input is carried by the client's first `config`; the
/// collateral refresh merges into the current `config` and never restores a withdrawn pair.
#[tokio::test]
async fn the_collateral_refresh_keeps_the_current_models() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    let first = client
        .sell(sale("m1", ENDPOINT, [3, 2, 5], 4))
        .await
        .unwrap();
    assert_eq!(first.accepted, None);
    let address = format!("{IP}:8701");
    let first_config = configs(&miner, 1).await;
    assert_eq!(
        first_config[0],
        json!({"address":address,"collateral":snp::collateral(),
            "models":{"m1":{ENDPOINT:pair([3, 2, 5], 4)}}})
    );
    // Two endpoints of one model and another model, each with its own prices.
    client
        .sell(sale("m1", OTHER_ENDPOINT, [4, 1, 6], 2))
        .await
        .unwrap();
    let added = client
        .sell(sale("m2", ENDPOINT, [7, 7, 9], 1))
        .await
        .unwrap();
    assert_eq!(added.accepted, Some(4));
    client
        .sell(sale("m1", ENDPOINT, [5, 2, 5], 8))
        .await
        .unwrap();
    client.withdraw("m1", OTHER_ENDPOINT).await.unwrap();
    let models = json!({"m1":{ENDPOINT:pair([5, 2, 5], 8)},"m2":{ENDPOINT:pair([7, 7, 9], 1)}});
    assert_eq!(configs_now(&miner).last().unwrap()["models"], models);
    // K4: a policy selection fetches the collateral again; the new one keeps the current models.
    feed.push(vec![event(VERIFIER, "tee.code.selected", json!({}))]);
    let refreshed = configs(&miner, 6).await.pop().unwrap();
    assert_eq!(refreshed["collateral"], json!(renewed()));
    assert_eq!(refreshed["models"], models);
}

fn configs_now(miner: &Miner) -> Vec<Value> {
    miner.configs()
}

/// T §9.4, P2: a refused `config` leaves the previous accepted one; one without an answer is
/// not sent again unless the miner's status shows that the miner did not take it, and no later
/// `config` overwrites it before.
#[tokio::test]
async fn a_refused_config_keeps_the_previous_one_and_an_unanswered_one_blocks_overwrites() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    configs(&miner, 1).await;
    miner.state().answers.push_back(Next::Refuse(400));
    let refused = client.sell(sale("m1", ENDPOINT, [1, 2, 1], 1)).await;
    assert!(matches!(refused, Err(Error::Invalid(_))));
    client
        .sell(sale("m2", ENDPOINT, [1, 1, 1], 1))
        .await
        .unwrap();
    assert_eq!(
        configs_now(&miner).last().unwrap()["models"],
        json!({"m2":{ENDPOINT:pair([1, 1, 1], 1)}})
    );
    // The answer of an accepted request is lost: its outcome is unknown until the status
    // shows the accepted sequence.
    let accepted = miner.state().secrets.len();
    miner.state().answers.push_back(Next::LostAccepted);
    let lost = client.sell(sale("m3", ENDPOINT, [2, 2, 2], 1)).await;
    assert!(matches!(lost, Err(Error::Unresolved(_))));
    assert_eq!(miner.state().secrets.len(), accepted + 1);
    let next = client
        .sell(sale("m4", ENDPOINT, [2, 2, 2], 1))
        .await
        .unwrap();
    // The status resolved the lost `config` as accepted; the next one keeps its pair.
    let models = configs_now(&miner).pop().unwrap()["models"].clone();
    assert!(models.get("m3").is_some() && models.get("m4").is_some());
    assert_eq!(next.accepted, Some(miner.state().last_seq));
    // A request that the miner did not get: the status shows it, so the next change sends the same
    // `config` under its own sequence first.
    let before = miner.state().secrets.len();
    miner.state().answers.push_back(Next::LostRefused);
    let lost = client.sell(sale("m5", ENDPOINT, [2, 2, 2], 1)).await;
    assert!(matches!(lost, Err(Error::Unresolved(_))));
    let next = client.withdraw("m4", ENDPOINT).await.unwrap();
    assert_eq!(next.accepted, Some(miner.state().last_seq));
    let mut sent = configs_now(&miner);
    let last = sent.pop().unwrap()["models"].clone();
    let models = sent.pop().unwrap()["models"].clone();
    assert!(models.get("m4").is_some() && models.get("m5").is_some());
    assert!(last.get("m4").is_none() && last.get("m5").is_some());
    let requests = miner
        .state()
        .requests
        .iter()
        .filter(|r| r.1 == "/v1/secrets")
        .count();
    assert_eq!(miner.state().secrets.len(), before + 2);
    // Two answers without a taken request: the refusal and the lost one.
    assert_eq!(requests, before + 2 + 2);
}

/// How a request goes without its answer.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// A front answers with this status.
    Status(u16),
    /// The connection breaks before the other side has the request.
    Broken,
    /// The other side did it, and the connection breaks.
    Lost,
    /// The other side did it, and its answer is cut.
    Cut,
    /// This request and all others get a 502 for an hour.
    Outage,
}

/// The miner, the vendor and the chain of one seller; the request `fault.0` of all gets no answer.
struct Net {
    miner: Miner,
    feed: Arc<Feed>,
    vendor: Renewing,
    requests: std::sync::atomic::AtomicUsize,
    fault: Option<(usize, Fault)>,
    outage: Mutex<Option<tokio::time::Instant>>,
}

impl Net {
    fn fault(&self) -> Option<Fault> {
        let at = self
            .requests
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (number, fault) = self.fault?;
        let mut outage = self.outage.lock().unwrap();
        if at == number {
            *outage = Some(tokio::time::Instant::now());
            return Some(fault);
        }
        let hour = std::time::Duration::from_secs(3600);
        let lasts = matches!(fault, Fault::Outage) && outage.is_some_and(|at| at.elapsed() < hour);
        lasts.then_some(fault)
    }
}

#[async_trait]
impl OperatorApi for Net {
    async fn request(
        &self,
        at: SocketAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        let status = match self.fault() {
            None => return self.miner.request(at, method, path, body).await,
            Some(Fault::Broken) => return Err("the connection broke off".into()),
            Some(Fault::Lost) => {
                self.miner.request(at, method, path, body).await?;
                return Err("the connection broke off".into());
            }
            Some(Fault::Cut) => {
                let mut answer = self.miner.request(at, method, path, body).await?;
                answer.body.truncate(1);
                return Ok(answer);
            }
            Some(Fault::Status(status)) => status,
            Some(Fault::Outage) => 502,
        };
        Ok(Answer {
            status,
            body: b"<html>front</html>".to_vec(),
            spki_sha256: Some(self.miner.spki),
        })
    }
}

#[async_trait]
impl Vendor for Net {
    async fn collateral(&self, evidence: &EvidenceEnvelope) -> Result<Collateral, Failure> {
        match self.fault() {
            None => self.vendor.collateral(evidence).await,
            Some(_) => Err(Failure::Transient("the vendor did not answer".into())),
        }
    }
}

#[async_trait]
impl Chain for Net {
    async fn wallet_binding(
        &self,
        address: [u8; 64],
    ) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        self.feed.wallet_binding(address).await
    }
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        self.feed.wallet_public_key(wallet)
    }
    fn book_address(&self, model: &str, method: u64) -> Option<[u8; 64]> {
        self.feed.book_address(model, method)
    }
    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        match self.fault() {
            None => self.feed.wallet_balance(wallet).await,
            Some(_) => None,
        }
    }
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        match self.fault() {
            None => self.feed.initialized(account).await,
            Some(_) => Err("no answer".into()),
        }
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        match self.fault() {
            None => self.feed.next_events().await,
            Some(_) => Err("no answer".into()),
        }
    }
    /// The network takes each message; its events follow, also when the answer is lost.
    async fn wallet_send(
        &self,
        key: &[u8],
        nonce: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        let service = call.to;
        self.feed.wallet_send(key, nonce, call).await?;
        let config = sandbox_settings();
        self.feed.push(vec![
            sandbox_sent(service, nonce, config),
            sandbox_configured(service, config),
        ]);
        match self.fault() {
            None => Ok(()),
            Some(_) => Err(tee_seller::SendError::unknown()),
        }
    }
}

/// A caller that makes its call again while the outcome is unknown.
async fn again<T>(mut call: impl AsyncFnMut() -> Result<T, Error>) -> T {
    loop {
        match call().await {
            Ok(done) => return done,
            Err(Error::Unavailable(_) | Error::Unresolved(_)) => {}
            Err(error) => panic!("{error:?}"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// The binding of a fresh miner, a grant, a sale, a renewal, a withdrawal and a Sandbox
/// configuration; gives the requests that it took.
async fn seller_cycle(fault: Option<(usize, Fault)>) -> usize {
    let owner = SigningKey::generate(&mut OsRng);
    let net = Arc::new(Net {
        miner: Miner::new(),
        feed: Feed::new(),
        vendor: Renewing::default(),
        requests: 0.into(),
        fault,
        outage: Mutex::default(),
    });
    let blocks = tokio::spawn({
        let feed = net.feed.clone();
        async move {
            loop {
                feed.push(Vec::new());
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    });
    let bound = Arc::new(Mutex::new(Vec::new()));
    let mut config = config(&owner, json!({}));
    config.on_bound = Some({
        let bound = bound.clone();
        Box::new(move |proof| bound.lock().unwrap().push(proof.clone()))
    });
    let client = SellerClient::connect(config, net.clone(), net.clone(), net.clone())
        .await
        .unwrap();
    assert_eq!(*bound.lock().unwrap(), [net.miner.state().binding.clone()]);
    let key = Zeroizing::new("key".to_owned());
    again(async || client.set_provider(ENDPOINT, Some(key.clone())).await).await;
    let options = sale("m", ENDPOINT, [1, 1, 1], 1);
    again(async || client.sell(options.clone()).await).await;
    let last = async |collateral: Value, models: Value| loop {
        let config = configs_now(&net.miner).pop().unwrap_or_default();
        if config["collateral"] == collateral && config["models"] == models {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    };
    while configs_now(&net.miner).is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let renewal = event(WALLET, "tee.registration_v2", json!({}));
    net.feed.push(vec![renewal]);
    let sold = json!({"m":{ENDPOINT:pair([1, 1, 1], 1)}});
    last(json!(renewed()), sold).await;
    again(async || client.withdraw("m", ENDPOINT).await).await;
    last(json!(renewed()), json!({})).await;
    let wanted = sandbox_settings();
    let configured = again(async || client.configure_sandboxes(wanted).await).await;
    assert_eq!(configured, wanted);
    assert_eq!(net.feed.count("sandbox.configure"), 1);
    assert_eq!(net.miner.secrets("seller/wallet").len(), 1);
    let status = again(async || client.status().await).await;
    assert_eq!(status.stopped, None);
    blocks.abort();
    net.requests.load(std::sync::atomic::Ordering::SeqCst)
}

/// T §9, §14, M P2, P19, 5.8: whichever request to the miner, the vendor or the chain gets no
/// answer, once or for an hour, the seller's work comes to its normal end, and nothing is bound,
/// installed or sent twice.
#[tokio::test(start_paused = true)]
async fn the_sellers_work_survives_each_request_without_an_answer() {
    let requests = seller_cycle(None).await;
    assert!(requests > 20, "{requests}");
    let mut failed = Vec::new();
    for number in 0..requests {
        for fault in [
            Fault::Status(502),
            Fault::Status(429),
            Fault::Broken,
            Fault::Lost,
            Fault::Cut,
            Fault::Outage,
        ] {
            let hours = std::time::Duration::from_secs(6 * 3600);
            let cycle = tokio::time::timeout(hours, seller_cycle(Some((number, fault))));
            let local = tokio::task::LocalSet::new();
            let ended = local.run_until(async { tokio::task::spawn_local(cycle).await });
            let ended = ended.await;
            if !matches!(ended, Ok(Ok(_))) {
                failed.push((number, fault));
            }
        }
    }
    assert!(failed.is_empty(), "{} {failed:?}", failed.len());
}

/// GOSH Sandbox §1, Interfaces §2, M G11, P19: the seller wallet sends `sandbox.configure` once
/// to its own service; the committed `configured` is the result and a refusal of its nonce is
/// reported; nothing is sent again.
#[tokio::test]
async fn configure_sandboxes_reports_the_committed_configuration_or_the_refusal() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let configure = |config| {
        let client = client.clone();
        tokio::spawn(async move { client.configure_sandboxes(config).await })
    };
    // M 3.1: the chain is read per block only until the configuration has its outcome.
    let waits = async |waiting: bool| {
        let order = std::sync::atomic::Ordering::SeqCst;
        let reached = async {
            while feed.waiting.load(order) != waiting {
                tokio::task::yield_now().await;
            }
        };
        let soon = std::time::Duration::from_secs(5);
        tokio::time::timeout(soon, reached).await.unwrap();
    };
    waits(false).await;
    let done = configure(wanted);
    let (nonce, call) = feed.sent("sandbox.configure", 0).await;
    assert_eq!(call.to, service);
    waits(true).await;
    use sandbox_records::Record as _;
    let configured = json!({"enabled":1,"min_price_per_second":"5",
        "profile":hex::encode(wanted.profile.to_canonical()),"slots":1});
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        event(service, "tee.sandbox.configured", configured),
    ]);
    assert_eq!(done.await.unwrap(), Ok(wanted));
    waits(false).await;
    assert_eq!(client.status().await.unwrap().sandbox, Some(wanted));

    let disabled = SandboxConfigure {
        enabled: false,
        ..wanted
    };
    let done = configure(disabled);
    let (nonce, _) = feed.sent("sandbox.configure", 1).await;
    let failed = json!({"to":hex::encode(service),"nonce":nonce,"status":1005});
    feed.push(vec![
        sandbox_sent(service, nonce, disabled),
        event(WALLET, "tee.call.failed", failed),
    ]);
    assert!(matches!(done.await.unwrap(), Err(Error::Refused(_))));
    assert_eq!(feed.count("sandbox.configure"), 2);
    assert_eq!(client.status().await.unwrap().sandbox, Some(wanted));
    // Security Protocol (ServiceInit): a newest `configured` that is not a valid configuration
    // leaves none; the older one does not stand in for it.
    let invalid = json!({"enabled":2,"min_price_per_second":"5","slots":1});
    feed.push(vec![event(service, "tee.sandbox.configured", invalid)]);
    while client.status().await.unwrap().sandbox.is_some() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// T §9.1: the models are the miner's discovered pairs; the offers are the pairs with
/// orderable funded slots at the applied `config`'s prices; requested, reserved, offered and
/// active are the measured seller's own counts.
#[tokio::test]
async fn models_offers_and_status_read_the_miners_report() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    configs(&miner, 1).await;
    client
        .sell(sale("m1", ENDPOINT, [3, 2, 5], 4))
        .await
        .unwrap();
    let sold = client
        .sell(sale("m1", OTHER_ENDPOINT, [4, 1, 6], 2))
        .await
        .unwrap();
    let seq = sold.accepted.unwrap();
    miner.state().status_extra = json!({
        "slots":{"max":6,"busy":1,"free":5,"connections":8},
        "profiles":{(ENDPOINT):{"models":["m1","m2"],"context_lengths":{"m1":4096,"m2":null},
            "ready":true,"slots":{"max":4},"probe":{"m1":{"ok":true}}},
            (OTHER_ENDPOINT):{"models":["m1"],"context_lengths":{"m1":null},"ready":false,
            "slots":{"max":0},"probe":null}},
        "sale_capacity":{"config_seq":seq,"models":{"m1":{
            (ENDPOINT):{"requested":4,"reserved":3,"offered":2,"active":1},
            (OTHER_ENDPOINT):{"requested":2,"reserved":0,"offered":0,"active":0}}}}});
    let models = client.models().await.unwrap();
    assert_eq!(models.len(), 3);
    let m1 = models
        .iter()
        .find(|m| m.model == "m1" && m.endpoint == ENDPOINT)
        .unwrap();
    assert_eq!(
        (m1.context_length, m1.ready, m1.qualified, m1.slots),
        (Some(4096), true, Some(true), Some(4))
    );
    let m2 = models.iter().find(|m| m.model == "m2").unwrap();
    assert_eq!((m2.context_length, m2.qualified), (None, None));
    assert!(matches!(client.offers().await, Err(Error::Unavailable(_))));
    let offer = |name| {
        event(
            [0x42; 64],
            name,
            json!({
                "seller_wallet":hex::encode(WALLET),
                "miner_pubkey":hex::encode(miner.sign.verifying_key().to_bytes()),
                "provider":hex::encode(sha2::Sha256::digest(ENDPOINT.as_bytes())),
                "rates_sha256":hex::encode(listed().digest()),
                "expires_at":snp::NOW + 100,
            }),
        )
    };
    feed.push(vec![offer("tee.offer.stored")]);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            if let Ok(offers) = client.offers().await {
                assert_eq!(
                    offers,
                    [OfferInfo {
                        model: "m1".into(),
                        endpoint: ENDPOINT.into(),
                        rates: listed(),
                        slots: 2,
                        expires_at: Some(snp::NOW + 100),
                    }]
                );
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    feed.push(vec![offer("tee.offer.deleted")]);
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while client.offers().await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let status = client.status().await.unwrap();
    assert_eq!(status.slots, Some((6, 1)));
    // The one shared limit less every pair's reservations; an unknown count is no zero.
    assert_eq!(status.available, Some(3));
    miner.state().status_extra["sale_capacity"]["models"]["m1"][OTHER_ENDPOINT]["reserved"] =
        Value::Null;
    assert_eq!(client.status().await.unwrap().available, None);
    let (applied, pairs) = status.sale.unwrap();
    assert_eq!(applied, seq);
    let other = pairs[&("m1".to_owned(), OTHER_ENDPOINT.to_owned())];
    assert_eq!(
        other,
        Allocation {
            requested: Some(2),
            reserved: Some(0),
            offered: Some(0),
            active: Some(0),
        }
    );
}

#[tokio::test]
async fn consolidated_offers_reject_inconsistent_prices_and_withdrawal() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    configs(&miner, 1).await;
    let seq = client
        .sell(sale("m1", ENDPOINT, [6, 2, 5], 2))
        .await
        .unwrap()
        .accepted
        .unwrap();
    let capacity = |seq| {
        json!({"config_seq":seq,"models":{"m1":{
        (ENDPOINT):{"requested":2,"reserved":2,"offered":2,"active":0}}}})
    };
    miner.state().status_extra["sale_capacity"] = capacity(seq);
    let rates = listed();
    feed.push(vec![
        event(
            [0x42; 64],
            "tee.offer.stored",
            json!({
                "seller_wallet":hex::encode(WALLET),
                "miner_pubkey":hex::encode(miner.sign.verifying_key().to_bytes()),
                "provider":hex::encode(sha2::Sha256::digest(ENDPOINT.as_bytes())),
                "rates_sha256":hex::encode(rates.digest()),
                "expires_at":snp::NOW + 100,
            }),
        ),
        event(
            WALLET,
            "tee.registration_v2",
            json!({
                "miner_pubkey":hex::encode(miner.sign.verifying_key().to_bytes()),
                "expires_at":snp::NOW + 100,
            }),
        ),
    ]);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while client.status().await.unwrap().registration != Some(snp::NOW + 100) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(client.offers().await, Err(Error::Unavailable(_))));

    let seq = client
        .withdraw("m1", ENDPOINT)
        .await
        .unwrap()
        .accepted
        .unwrap();
    miner.state().status_extra["sale_capacity"] = capacity(seq);
    miner.state().status_extra["sale_capacity"]["models"]["m1"][ENDPOINT]["requested"] = json!(0);
    assert!(matches!(client.offers().await, Err(Error::Unavailable(_))));
}

#[tokio::test]
async fn consolidated_collateral_and_sandbox_allocate_distinct_wallet_nonces() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let initial = snp::NOW * 1000 + 1_000_000;
    feed.push(vec![wallet_sent(initial)]);
    let config = config(&owner, json!({}));
    let mut client = SellerClient::connect(config, feed.clone(), Arc::new(Synthetic), miner)
        .await
        .unwrap();
    // P2: the collateral duty of a platform that goes through a cache entry.
    client.task.abort();
    let (chain, admin) = (client.chain.clone(), client.admin.clone());
    let (seller, nonces) = (client.seller.clone(), client.wallet_nonce.clone());
    client.task = tokio::spawn(async move {
        let input = CollateralInput::Cache;
        let ended = run_observed(
            &*chain,
            &*admin,
            &Synthetic,
            &seller,
            input,
            &nonces,
            &|_, _| {},
        );
        let Err(_) = ended.await;
    });
    let client = Arc::new(client);
    let sending = client.clone();
    let sandbox = tokio::spawn(async move {
        sending
            .configure_sandboxes(SandboxConfigure {
                enabled: true,
                min_price_per_second: 5,
                slots: 1,
                profile: Profile {
                    vcpu: 1,
                    ram_mib: 1024,
                    disk_mib: 5120,
                },
            })
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (sandbox_nonce, _) = feed.sent("sandbox.configure", 0).await;
        assert_eq!(sandbox_nonce, initial + 1);
        feed.push(vec![wallet_sent(initial)]);
        let (collateral_nonce, _) = feed.sent("tee.prepare_collateral", 0).await;
        assert_eq!(collateral_nonce, sandbox_nonce + 1);
    })
    .await
    .unwrap();
    sandbox.abort();
}

/// P2, P8, T §9.4 (review S2): a withdrawal whose request the miner accepted but whose caller
/// dropped it before the answer stays unresolved; the next collateral refresh reconciles it
/// with the miner's status and never sends the withdrawn pair again.
#[tokio::test]
async fn a_dropped_withdrawal_is_reconciled_before_the_next_refresh() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    configs(&miner, 1).await;
    client
        .sell(sale("m1", ENDPOINT, [3, 2, 5], 1))
        .await
        .unwrap();
    client
        .sell(sale("m1", OTHER_ENDPOINT, [4, 1, 6], 1))
        .await
        .unwrap();
    miner.state().answers.push_back(Next::Hang);
    let withdrawing = {
        let client = client.clone();
        tokio::spawn(async move { client.withdraw("m1", OTHER_ENDPOINT).await })
    };
    let withdrawn = configs(&miner, 4).await.pop().unwrap();
    withdrawing.abort();
    assert_eq!(
        withdrawn["models"],
        json!({"m1":{ENDPOINT:pair([3, 2, 5], 1)}})
    );
    feed.push(vec![event(VERIFIER, "tee.code.selected", json!({}))]);
    let refreshed = configs(&miner, 5).await.pop().unwrap();
    assert_eq!(refreshed["collateral"], json!(renewed()));
    assert_eq!(refreshed["models"], withdrawn["models"]);
}

/// T §9.4: a definitively refused withdrawal leaves the final JSON-safe sequence available.
#[tokio::test]
async fn a_refused_withdrawal_leaves_the_next_secret_sequence_available() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    drop(connect(&miner, &feed, &owner).await.unwrap());
    let last = (1u64 << 53) - 1;
    miner.state().last_seq = last - 2;
    let feed = Feed::new();
    let client = connect(&miner, &feed, &owner).await.unwrap();
    client
        .sell(sale("m1", ENDPOINT, [3, 2, 5], 1))
        .await
        .unwrap();
    let config = configs(&miner, 1).await.pop().unwrap();
    assert_eq!(
        config["models"],
        json!({"m1":{ENDPOINT:pair([3, 2, 5], 1)}})
    );
    assert_eq!(miner.state().last_seq, last - 1);

    miner.state().answers.push_back(Next::Refuse(400));
    assert!(matches!(
        client.withdraw("m1", ENDPOINT).await,
        Err(Error::Invalid(_))
    ));
    assert_eq!(miner.state().last_seq, last - 1);
    assert_eq!(configs_now(&miner), [config]);

    let withdrawn = client.withdraw("m1", ENDPOINT).await.unwrap();
    assert_eq!(withdrawn.accepted, Some(last));
    assert_eq!(configs_now(&miner).last().unwrap()["models"], json!({}));
    drop(client);

    let restored = connect(&miner, &Feed::new(), &owner).await.unwrap();
    assert!(matches!(
        restored.set_provider(ENDPOINT, None).await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(miner.state().last_seq, last);
}

/// GOSH Sandbox §1, M G11, P19 (review S3): a `configured` of an earlier call that precedes this
/// call's wallet send, in the same read, is not this call's result; only the committed values
/// it asked for are.
#[tokio::test]
async fn an_earlier_configured_row_does_not_confirm_a_later_configuration() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let enabled = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    let disabled = SandboxConfigure {
        enabled: false,
        ..enabled
    };
    use sandbox_records::Record as _;
    let configured = |config: SandboxConfigure| {
        let data = json!({"enabled":u64::from(config.enabled),
            "min_price_per_second":config.min_price_per_second.to_string(),
            "profile":hex::encode(config.profile.to_canonical()),"slots":config.slots});
        event(service, "tee.sandbox.configured", data)
    };
    let done = {
        let client = client.clone();
        tokio::spawn(async move { client.configure_sandboxes(disabled).await })
    };
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    // One read holds the earlier call's row and then this call's send; the call scans it and
    // waits. A later empty read wakes it again before its own row arrives.
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(20));
    feed.push(vec![
        configured(enabled),
        sandbox_sent(service, nonce, disabled),
    ]);
    while client.status().await.unwrap().sandbox != Some(enabled) {
        pause().await;
    }
    pause().await;
    feed.push(Vec::new());
    pause().await;
    feed.push(vec![configured(disabled)]);
    assert_eq!(done.await.unwrap(), Ok(disabled));
}

/// GOSH Sandbox §1, §5 (review S4): the events that connect reads before the client's own view
/// starts are part of that view.
#[tokio::test]
async fn the_events_read_while_connecting_are_in_the_view() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let committed = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    };
    use sandbox_records::Record as _;
    let configured = json!({"enabled":1,"min_price_per_second":"5",
        "profile":hex::encode(committed.profile.to_canonical()),"slots":1});
    let delivered = json!({"seller_wallet":hex::encode(WALLET),"starts_at":100,"ends_at":160,
        "rent":"300"});
    let order = [0x71; 64];
    feed.push(vec![
        event(service, "tee.sandbox.configured", configured),
        event(order, tee_seller::sandbox::ORDER_CREATED,
            json!({"seller_wallet":hex::encode(WALLET),"terms_sha256":hex::encode([0x19;32]),"rent":"300"})),
        event(order, tee_seller::sandbox::LEASE_DELIVERED, delivered),
    ]);
    let client = SellerClient::connect(
        config(&owner, json!({})),
        feed.clone(),
        Arc::new(Synthetic),
        miner.clone(),
    )
    .await
    .unwrap();
    assert_eq!(client.status().await.unwrap().sandbox, Some(committed));
    let rentals = client.sandboxes();
    assert_eq!(rentals.len(), 1);
    assert_eq!((rentals[0].order, rentals[0].rent), (order, 300));
}

/// T §9.1 (review S7): without the seller's `sale_capacity` the offers are unknown, not none.
#[tokio::test]
async fn offers_without_a_capacity_snapshot_are_unavailable() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    assert!(matches!(client.offers().await, Err(Error::Unavailable(_))));
}

/// P2, T §9.4 (review S8): a pair the shared validator refuses is refused when it is set, also
/// before the first collateral input, and does not stop the client's first `config`.
#[tokio::test]
async fn an_invalid_pair_is_refused_before_the_first_config() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&miner, &feed, &owner).await.unwrap();
    let refused = client.sell(sale("m1", ENDPOINT, [1, 2, 3], 1)).await;
    assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    client
        .sell(sale("m1", ENDPOINT, [3, 2, 3], 1))
        .await
        .unwrap();
    let first = configs(&miner, 1).await;
    assert_eq!(
        first[0]["models"],
        json!({"m1":{ENDPOINT:pair([3, 2, 3], 1)}})
    );
}

/// T §9.4, T §9 JSON integers up to 2^53 - 1 (review S10): with no next secret sequence in that
/// range the client reports it and sends nothing.
#[tokio::test]
async fn an_exhausted_secret_sequence_is_reported() {
    let owner = SigningKey::generate(&mut OsRng);
    for last_seq in [(1u64 << 53) - 1, u64::MAX] {
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        miner.state().last_seq = last_seq;
        let refused = connect(&miner, &feed, &owner).await;
        assert!(
            matches!(refused, Err(Error::Unavailable(_))),
            "{last_seq}: {:?}",
            refused.err()
        );
        assert!(miner.state().secrets.is_empty());
    }
}

/// K1, W3, seller SDK proposal §3 (review S1): a wallet key whose K1 address is not the
/// designated seller wallet, or a miner whose measured seller published another wallet key, is
/// refused before any binding or secret.
#[tokio::test]
async fn connect_refuses_a_wallet_key_of_another_wallet() {
    let owner = SigningKey::generate(&mut OsRng);
    for published in [false, true] {
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        if published {
            miner.state().seller_wallet = Some([0x56; 32]);
        } else {
            *feed.address.lock().unwrap() = Some([0x5f; 64]);
        }
        let refused = connect(&miner, &feed, &owner).await;
        assert!(
            matches!(refused, Err(Error::Invalid(_) | Error::Identity(_))),
            "{:?}",
            refused.err()
        );
        let state = miner.state();
        assert!(state
            .requests
            .iter()
            .all(|r| r.1 != "/v1/operator" && r.1 != "/v1/secrets"));
    }
}

/// T §14 step 3 (review S1): a restore requires the expected miner and its exact original owner
/// binding; another miner this owner bound for the same wallet, or a fresh miner, is not the
/// restored one and gets no secret.
#[tokio::test]
async fn a_restore_requires_the_original_binding() {
    let owner = SigningKey::generate(&mut OsRng);
    let (first, feed) = (Arc::new(Miner::new()), Feed::new());
    drop(connect(&first, &feed, &owner).await.unwrap());
    let original = first.state().binding.clone();
    let (second, feed) = (Arc::new(Miner::new()), Feed::new());
    drop(connect(&second, &feed, &owner).await.unwrap());
    for miner in [second, Arc::new(Miner::new())] {
        let secrets = miner.state().secrets.len();
        let feed = Feed::new();
        feed.push(Vec::new());
        let mut restoring = config(&owner, json!({}));
        restoring.restore = Some(original.clone());
        let refused =
            SellerClient::connect(restoring, feed, Arc::new(Synthetic), miner.clone()).await;
        assert!(
            matches!(refused, Err(Error::Identity(_))),
            "{:?}",
            refused.err()
        );
        assert_eq!(miner.state().secrets.len(), secrets);
        assert!(miner.state().binding.is_null() || miner.state().binding != original);
    }
    let feed = Feed::new();
    feed.push(Vec::new());
    let mut restoring = config(&owner, json!({}));
    restoring.restore = Some(original);
    let restored = SellerClient::connect(restoring, feed, Arc::new(Synthetic), first.clone());
    assert!(restored.await.unwrap().status().await.unwrap().owner_bound);
}

/// T §14 step 4, M 5.8: a failed chain read after the one-time binding is repeated, and the owner
/// already has the binding's proof when the miner then refuses to attest, so that the next
/// connection restores the miner it bound.
#[tokio::test(start_paused = true)]
async fn a_connection_that_fails_after_the_binding_leaves_its_proof() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    miner.state().attest_refusals =
        [(503, "not_ready"), (500, "internal"), (400, "malformed")].into();
    feed.push(Vec::new());
    feed.push(Vec::new());
    let kept = Arc::new(Mutex::new(None));
    let mut binding = config(&owner, json!({}));
    binding.on_bound = Some({
        let (kept, feed) = (kept.clone(), feed.clone());
        Box::new(move |proof| {
            *kept.lock().unwrap() = Some(proof.clone());
            feed.failing.store(2, std::sync::atomic::Ordering::SeqCst);
        })
    });
    let failed =
        SellerClient::connect(binding, feed.clone(), Arc::new(Synthetic), miner.clone()).await;
    let error = Error::Unavailable("POST /v1/attest answered 400 Bad Request".into());
    assert_eq!(failed.err(), Some(error));
    let proof = kept.lock().unwrap().take();
    assert_eq!(proof.as_ref(), Some(&miner.state().binding));
    feed.push(Vec::new());
    let mut restoring = config(&owner, json!({}));
    restoring.restore = proof;
    let restored = SellerClient::connect(restoring, feed, Arc::new(Synthetic), miner.clone());
    assert!(restored.await.unwrap().status().await.unwrap().owner_bound);
}

/// M 3.1, 5.8: a seller whose first reads of the chain and of its miner fail starts once they
/// succeed, also right after a start with a wrong provider key, and a failed status read after an
/// accepted change leaves only its report unknown.
#[tokio::test(start_paused = true)]
async fn failed_reads_at_the_start_do_not_end_the_seller() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    feed.failing.store(2, std::sync::atomic::Ordering::SeqCst);
    miner.state().offline = true;
    miner.state().lost_status = true;
    // The chain goes on while the miner is silent.
    (0..5).for_each(|_| feed.push(Vec::new()));
    let later = miner.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        later.state().offline = false;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
        later.state().lost_status = false;
    });
    let client = connect(&miner, &feed, &owner).await.unwrap();
    let key = |key: &str| Some(Zeroizing::new(key.to_owned()));
    miner.state().answers.push_back(Next::Refuse(400));
    let wrong = client.set_provider(ENDPOINT, key("wrong")).await;
    assert!(matches!(wrong, Err(Error::Invalid(_))), "{wrong:?}");
    drop(client);
    let feed = Feed::new();
    feed.failing.store(2, std::sync::atomic::Ordering::SeqCst);
    let client = connect(&miner, &feed, &owner).await.unwrap();
    client.set_provider(ENDPOINT, key("right")).await.unwrap();
    miner.state().lost_status = true;
    let sale = client.sell(sale("m", ENDPOINT, [1, 1, 1], 1)).await;
    let sale = sale.unwrap();
    assert_eq!((sale.applied, sale.allocation), (None, None));
    miner.state().lost_status = false;
    assert!(client.status().await.unwrap().owner_bound);
}

/// P2, P19, T §9.4: a `config` that did not reach the miner goes again under its own sequence, and
/// one whose answer alone was lost does not.
#[tokio::test(start_paused = true)]
async fn the_first_config_survives_a_broken_connection() {
    for (lost, sent) in [(Next::LostRefused, 2), (Next::LostAccepted, 1)] {
        let owner = SigningKey::generate(&mut OsRng);
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        let client = connect(&miner, &feed, &owner).await.unwrap();
        miner.state().answers.push_back(lost);
        feed.push(Vec::new());
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        assert_eq!(miner.configs().len(), 1);
        assert_eq!(client.status().await.unwrap().stopped, None);
        let state = miner.state();
        let secrets = state.requests.iter().filter(|r| r.1 == "/v1/secrets");
        // The wallet, then the `config` requests.
        assert_eq!(secrets.count(), 1 + sent);
        let seqs: Vec<u64> = state.secrets.iter().map(|s| s.2).collect();
        assert_eq!(seqs, [1, 2]);
    }
}

/// The status says why the client's collateral duty stopped.
#[tokio::test]
async fn the_status_gives_the_reason_of_a_stopped_duty() {
    use crate::tests::{milan, scripted_origin};
    let (call, path, answers) = milan();
    let (base, asked) = scripted_origin(answers, true).await;
    struct Limited(
        crate::ChipVendor,
        EvidenceEnvelope,
        std::sync::atomic::AtomicU64,
    );
    #[async_trait]
    impl Vendor for Limited {
        async fn collateral(&self, evidence: &EvidenceEnvelope) -> Result<Collateral, Failure> {
            if self.2.load(std::sync::atomic::Ordering::SeqCst) == 2 {
                return Err("the chip has no concrete identity".into());
            }
            self.0.collateral(&self.1).await?;
            self.2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Synthetic.collateral(evidence).await
        }
    }
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    feed.push(Vec::new());
    feed.push(Vec::new());
    let config = config(&owner, json!({}));
    let recorded = crate::vendor::recorded(reqwest::Client::new(), &base);
    let vendor = Arc::new(Limited(recorded, call.submission.evidence, 0.into()));
    let client = SellerClient::connect(config, feed.clone(), vendor, miner)
        .await
        .unwrap();
    assert_eq!(asked.lock().unwrap()[..2], [path.clone(), path]);
    assert_eq!(client.status().await.unwrap().stopped, None);
    feed.push(Vec::new());
    while client.status().await.unwrap().stopped.is_none() {
        tokio::task::yield_now().await;
    }
    let stopped = client.status().await.unwrap().stopped;
    assert_eq!(
        stopped.as_deref(),
        Some("the chip has no concrete identity")
    );
}

fn sandbox_settings() -> SandboxConfigure {
    SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_second: 5,
        slots: 1,
    }
}

fn sandbox_configured(service: [u8; 64], config: SandboxConfigure) -> Event {
    use sandbox_records::Record as _;
    event(
        service,
        tee_seller::sandbox::CONFIGURED,
        json!({"enabled":u64::from(config.enabled),"min_price_per_second":config.min_price_per_second.to_string(),
            "profile":hex::encode(config.profile.to_canonical()),"slots":config.slots}),
    )
}

fn sandbox_sent(service: [u8; 64], nonce: u64, config: SandboxConfigure) -> Event {
    event(
        WALLET,
        "tee.wallet.sent",
        json!({"nonce":nonce,"to":hex::encode(service),
            "method":tee_seller::method_id("sandbox.configure"),
            "body_sha256":hex::encode(tee_seller::sandbox::configure_sha256(&config))}),
    )
}

#[tokio::test]
async fn a_cancelled_sandbox_configuration_is_not_resubmitted() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = sandbox_settings();
    *feed.send_wait.lock().unwrap() = Some(Arc::new(tokio::sync::Notify::new()));
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        client.configure_sandboxes(wanted),
    )
    .await;
    assert_eq!(feed.count("sandbox.configure"), 1);
    assert!(matches!(result, Ok(Err(Error::Unresolved(_)))));
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted),
    ]);
    while client.status().await.unwrap().sandbox != Some(wanted) {
        tokio::task::yield_now().await;
    }

    let second = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (second_nonce, _) = feed.sent("sandbox.configure", 1).await;
    assert!(second_nonce > nonce);
    feed.push(vec![
        sandbox_sent(service, second_nonce, wanted),
        event(
            WALLET,
            "tee.call.failed",
            json!({"nonce":second_nonce,"to":hex::encode(service),"status":1005}),
        ),
    ]);
    assert!(matches!(second.await.unwrap(), Err(Error::Refused(_))));
}

/// W1: a larger number on an unrelated request cannot resolve this submission.
#[tokio::test]
async fn a_larger_configuration_nonce_cannot_decide_another_send() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = sandbox_settings();
    let other = SandboxConfigure {
        min_price_per_second: 9,
        ..wanted
    };
    let first = snp::NOW * 1000;
    feed.push(vec![
        sandbox_sent(service, first + 1, other),
        sandbox_sent(service, first, wanted),
        sandbox_configured(service, other),
    ]);
    let client = connect(&miner, &feed, &owner).await.unwrap();
    let status = client.status().await.unwrap();
    assert_eq!(status.sandbox, Some(other));
    assert_eq!(status.sandbox_pending_nonce, Some(first));
}

#[tokio::test]
async fn a_cancelled_unknown_send_reconciles_the_original_queue_refusal() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    *feed.send_error.lock().unwrap() = Some(tee_seller::SendError::Unknown {
        message_hash: Some("configure-message".into()),
        node: Some("producer".into()),
    });
    let wanted = sandbox_settings();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        feed.queue_seen.notified(),
    )
    .await
    .unwrap();
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(
        client.status().await.unwrap().sandbox_pending_nonce,
        Some(nonce)
    );

    *feed.queue_refusal.lock().unwrap() = Some("native refusal".into());
    assert_eq!(
        client.configure_sandboxes(wanted).await,
        Err(Error::Refused(format!(
            "Sandbox nonce {nonce}: native refusal"
        )))
    );
    assert_eq!(feed.count("sandbox.configure"), 1);
    assert_eq!(client.status().await.unwrap().sandbox_pending_nonce, None);
}

/// Security Protocol (ServiceInit): the service is deployed before it is configured. A call to an
/// address without an account runs no contract and brings no callback, so it is not sent.
#[tokio::test]
async fn a_configuration_is_not_sent_to_an_undeployed_service() {
    use std::sync::atomic::Ordering::SeqCst;
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = sandbox_settings();
    feed.no_service.store(true, SeqCst);
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        client.configure_sandboxes(wanted),
    )
    .await;
    assert_eq!(
        refused.expect("the client waits for an answer that never comes"),
        Err(Error::Unavailable(
            "the Sandbox service is not deployed".into()
        ))
    );
    assert_eq!(feed.count("sandbox.configure"), 0);

    feed.no_service.store(false, SeqCst);
    let done = tokio::spawn(async move { client.configure_sandboxes(wanted).await });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted),
    ]);
    assert_eq!(done.await.unwrap(), Ok(wanted));
}

/// The client sends `wanted` as its `n`-th configuration and the service commits it.
async fn configures(client: &Arc<SellerClient>, feed: &Feed, wanted: SandboxConfigure, n: usize) {
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let client_ = client.clone();
    let done = tokio::spawn(async move { client_.configure_sandboxes(wanted).await });
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        feed.sent("sandbox.configure", n),
    )
    .await;
    let Ok((nonce, _)) = sent else {
        panic!("not sent: {:?}", done.await.unwrap());
    };
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted),
    ]);
    assert_eq!(done.await.unwrap(), Ok(wanted));
    assert_eq!(client.status().await.unwrap().sandbox_pending_nonce, None);
}

/// M P19, W1: the wallet executed an earlier send that has no answer. Its messages reach the
/// service in the order of their nonces, so a later whole configuration does not depend on it.
#[tokio::test]
async fn an_executed_send_without_an_answer_does_not_block_the_next_configuration() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = sandbox_settings();
    let lost = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (first, _) = feed.sent("sandbox.configure", 0).await;
    lost.abort();
    assert!(lost.await.unwrap_err().is_cancelled());
    // Nothing shows yet that the wallet executed the send.
    let unresolved = client.configure_sandboxes(wanted).await;
    assert!(matches!(unresolved, Err(Error::Unresolved(_))));
    // Another send of the wallet configures the service, which shows that the client read both.
    let other = SandboxConfigure {
        min_price_per_second: 9,
        ..wanted
    };
    feed.push(vec![
        sandbox_sent(service, first, wanted),
        sandbox_sent(service, first + 1, other),
        sandbox_configured(service, other),
    ]);
    while client.status().await.unwrap().sandbox != Some(other) {
        tokio::task::yield_now().await;
    }
    configures(&client, &feed, wanted, 1).await;
}

/// The same for a new client, which reads the earlier send from the wallet's history.
#[tokio::test]
async fn a_replayed_send_without_an_answer_does_not_block_a_new_client() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let (lost, wanted) = (snp::NOW * 1000, sandbox_settings());
    feed.push(vec![sandbox_sent(service, lost, wanted)]);
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let status = client.status().await.unwrap();
    assert_eq!(status.sandbox_pending_nonce, Some(lost));
    configures(&client, &feed, wanted, 0).await;
    assert!(feed.sent("sandbox.configure", 0).await.0 > lost);
}

/// W1, S7: the service's event names no send. Of two sends of one configuration the first can have
/// caused it, and the second wants no other: the call is done, nothing is sent again, and a later
/// refusal of the second send changes nothing.
#[tokio::test]
async fn the_configuration_of_an_earlier_equal_send_answers_the_call() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
    let wanted = sandbox_settings();
    let done = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    feed.push(vec![
        sandbox_sent(service, nonce - 1, wanted),
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted),
    ]);
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), done).await;
    assert_eq!(result.unwrap().unwrap(), Ok(wanted));
    let failed = json!({"nonce":nonce,"to":hex::encode(service),"status":1005});
    feed.push(vec![event(WALLET, "tee.call.failed", failed)]);
    let status = client.status().await.unwrap();
    assert_eq!(status.sandbox, Some(wanted));
    assert_eq!(status.sandbox_pending_nonce, None);
    assert_eq!(feed.count("sandbox.configure"), 1);
}

#[tokio::test]
async fn sandbox_orders_need_verified_creation_and_show_undelivered_orders() {
    use sandbox_records::Record as _;
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let order = [0x71; 64];
    let impostor = [0x72; 64];
    let terms = Terms {
        customer_pubkey: ed25519_dalek::SigningKey::from_bytes(&[0x76; 32])
            .verifying_key()
            .to_bytes(),
        profile: sandbox_settings().profile,
        seconds: 1,
        price_per_second: 300,
        access_key: [0x77; 32],
        seller_wallet: WALLET,
        inference: None,
        byop: false,
        referral_policy: sandbox_records::ReferralPolicy::default(),
    };
    feed.push(vec![
        event(
            order,
            tee_seller::sandbox::ORDER_CREATED,
            json!({"seller_wallet":hex::encode(WALLET),"terms_sha256":hex::encode(terms.sha256()),
                "terms":hex::encode(terms.to_canonical()),"rent":"300"}),
        ),
        event(
            impostor,
            tee_seller::sandbox::LEASE_DELIVERED,
            json!({"seller_wallet":hex::encode(WALLET),"starts_at":100,"ends_at":160,"rent":"500"}),
        ),
    ]);
    let client = SellerClient::connect(
        config(&owner, json!({})),
        feed.clone(),
        Arc::new(Synthetic),
        miner,
    )
    .await
    .unwrap();
    let rentals = client.sandboxes();
    assert_eq!(rentals.iter().map(|r| r.order).collect::<Vec<_>>(), [order]);
    let rental = &rentals[0];
    assert_eq!(rental.terms.as_ref(), Some(&terms));
    assert_eq!(
        (
            rental.delivered,
            rental.starts_at,
            rental.ends_at,
            rental.closed,
            rental.refund_sent
        ),
        (None, None, None, None, None)
    );

    feed.push(vec![
        event(
            order,
            "tee.sandbox.order_authorized",
            json!({"order_sha256":hex::encode([0x42; 32])}),
        ),
        event(
            order,
            tee_seller::sandbox::LEASE_DELIVERED,
            json!({"seller_wallet":hex::encode(WALLET),"starts_at":100,"ends_at":160,"rent":"300"}),
        ),
        event(
            order,
            tee_seller::sandbox::LEASE_CLOSED,
            json!({"delivered":1,"closed_at":130,"starts_at":100,"ends_at":160,
                "paid":"150","rent_refund":"150","refund":"162"}),
        ),
        event(order, "tee.sandbox.refund_sent", json!({"amount":"10"})),
    ]);
    let rental = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let rental = client.status().await.unwrap().rentals.remove(0);
            if rental.refund_sent.is_some() {
                break rental;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(rental.order_sha256, Some([0x42; 32]));
    assert_eq!(rental.delivered, Some(true));
    assert_eq!((rental.starts_at, rental.ends_at), (Some(100), Some(160)));
    let bill = tee_seller::sandbox::Closed {
        delivered: true,
        closed_at: 130,
        starts_at: 100,
        ends_at: 160,
        paid: 150,
        rent_refund: 150,
        refund: 162,
    };
    assert_eq!(rental.closed, Some(bill));
    assert_eq!(rental.refund_sent, Some(10));
}

#[tokio::test]
async fn status_reports_native_settlements_and_keeps_unavailable_facts_unknown() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let book = [0x42; 64];
    let stream = [0x45; 64];
    let closed = |wallet, n, commission: Option<&str>| {
        let mut data = json!({
            "seller_wallet": hex::encode(wallet), "stream": hex::encode(stream), "n": n,
            "amount": "300", "status": 1, "code": 200, "input": 10, "cached": 3,
            "output": 12, "first_token_ms": 4, "generation_ms": 8
        });
        if let Some(commission) = commission {
            data["commission"] = json!(commission);
        }
        event(book, "tee.request.closed", data)
    };
    let mine = closed(WALLET, 1, Some("0"));
    feed.push(vec![
        mine.clone(),
        mine,
        closed([0x46; 64], 2, Some("40")),
        closed(WALLET, 3, Some("39")),
        closed(WALLET, 4, None),
    ]);
    let client = SellerClient::connect(
        config(&owner, json!({})),
        feed.clone(),
        Arc::new(Synthetic),
        miner,
    )
    .await
    .unwrap();
    let status = client.status().await.unwrap();
    assert_eq!(status.wallet, WALLET);
    assert_eq!(status.wallet_balance, None);
    assert_eq!(status.sandbox_hosting_ready, None);
    assert!(status.rentals.is_empty());
    assert_eq!(
        status.request_closures,
        [(1, Some(0)), (3, Some(39)), (4, None)].map(|(n, commission)| RequestClosure {
            book,
            stream,
            n,
            status: 1,
            amount: 300,
            commission,
            tokens: [10, 3, 12]
        })
    );
    *feed.balance.lock().unwrap() = Some(0);
    assert_eq!(client.status().await.unwrap().wallet_balance, Some(0));
}

/// The production client draws a new nonce. A recorded response cannot cross that boundary.
pub(super) async fn replay_connect(
    recorded: u32,
    vendor: Arc<dyn Vendor>,
    attestation: Answer,
    policy: VerificationPolicy,
) {
    struct Replay(Mutex<Option<Answer>>);
    #[async_trait]
    impl OperatorApi for Replay {
        async fn request(
            &self,
            _: SocketAddr,
            method: Method,
            path: &str,
            _: Option<&Value>,
        ) -> Result<Answer, String> {
            match (method, path) {
                (Method::POST, "/v1/attest") => Ok(self.0.lock().unwrap().take().unwrap()),
                (Method::GET, "/v1/status") => Err("attestation accepted".into()),
                _ => panic!("unexpected operator request"),
            }
        }
    }

    let feed = Feed::at(u64::from(recorded));
    feed.push(Vec::new());
    let owner = SigningKey::generate(&mut OsRng);
    let mut cfg = config(&owner, json!({}));
    cfg.policy = policy;
    let api = Arc::new(Replay(Mutex::new(Some(attestation))));
    let error = SellerClient::connect(cfg, feed, vendor, api)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, Error::Identity(reason) if reason == "InvalidBinding"),
        "{error:?}"
    );
}

#[tokio::test]
async fn retry_config_only_after_a_new_block() {
    for reason in ["NonceReplay", "MessageExpired"] {
        let owner = SigningKey::generate(&mut OsRng);
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        let client = connect(&miner, &feed, &owner).await.unwrap();
        let service = tee_seller::sandbox::service_address(&release(), &[0x77; 32]).unwrap();
        let wanted = sandbox_settings();
        *feed.send_error.lock().unwrap() = Some(tee_seller::SendError::Refused(reason.into()));
        let task = tokio::spawn(async move { client.configure_sandboxes(wanted).await });
        let (first, _) = feed.sent("sandbox.configure", 0).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert_eq!(feed.count("sandbox.configure"), 1);
        feed.advance.store(10, std::sync::atomic::Ordering::SeqCst);
        feed.push(vec![]);
        let (next, _) = feed.sent("sandbox.configure", 1).await;
        assert!(next > first);
        feed.push(vec![
            sandbox_sent(service, next, wanted),
            sandbox_configured(service, wanted),
        ]);
        assert_eq!(task.await.unwrap(), Ok(wanted));
    }
}

#[tokio::test]
async fn permanent_wallet_refusals_return_the_original_reason_once() {
    for reason in [
        "AccountKeyNotAllowed",
        "InvalidUserSignature",
        "AuthIdentityMismatch",
        "BmTokenRequired",
        "InvalidBmToken",
        "TokenExpiredOrRevoked",
        "InvalidExternalTime",
        "ExternalValueNotAllowed",
        "ReservedBitsNonZero",
        "cannot pay the external: RouteRequiresFee",
        "cannot pay the external: InsufficientBalance",
        "InsufficientBalance",
        "invalid wallet call",
        "invalid wallet key",
        "the AVM SDK did not start: unavailable",
        "unknown refusal",
    ] {
        let owner = SigningKey::generate(&mut OsRng);
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        let client = connect(&miner, &feed, &owner).await.unwrap();
        *feed.send_error.lock().unwrap() = Some(tee_seller::SendError::Refused(reason.into()));
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.configure_sandboxes(sandbox_settings()),
        )
        .await
        .expect(reason);
        assert_eq!(result, Err(Error::Refused(reason.into())));
        assert_eq!(feed.count("sandbox.configure"), 1);
    }
}

async fn replaced_feed() -> (Arc<Miner>, Arc<Feed>, SigningKey) {
    let owner = SigningKey::generate(&mut OsRng);
    let (old, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = connect(&old, &feed, &owner).await.unwrap();
    drop(client);
    let mut next = Miner::new();
    next.spki = [0x79; 32];
    next.state().binding = old.state().binding.clone();
    let key = hex::encode(old.sign.verifying_key().to_bytes());
    let mut rows = vec![event(
        WALLET,
        "tee.registration_v2",
        json!({"miner_pubkey":key}),
    )];
    for (book, provider) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
        rows.push(event([book;64], "tee.offer.stored", json!({
            "seller_wallet":hex::encode(WALLET),"miner_pubkey":key,
            "provider":hex::encode([provider;32]),"expires_at":snp::NOW + u64::from(provider != 2 || book != 2),
        })));
    }
    rows.push(event(
        [2; 64],
        "tee.stream.deployed",
        json!({"seller_wallet":hex::encode(WALLET)}),
    ));
    rows.push(event([3;64],"tee.offer.stored",json!({"seller_wallet":hex::encode(WALLET),
        "miner_pubkey":hex::encode([9;32]),"provider":hex::encode([1;32]),"expires_at":snp::NOW+100})));
    rows.push(wallet_sent(snp::NOW * 1000 + 123));
    feed.push(rows);
    (Arc::new(next), feed, owner)
}

#[tokio::test]
async fn replacement_restart_withdraws_three_live_offers_even_with_an_open_deal() {
    let (miner, feed, owner) = replaced_feed().await;
    let run = connect(&miner, &feed, &owner);
    let answers = async {
        let mut last = snp::NOW * 1000 + 123;
        for (i, (book, provider)) in [(1, 1), (1, 2), (2, 1)].into_iter().enumerate() {
            let (nonce, call) = feed.sent("withdraw", i).await;
            assert!(nonce > last);
            last = nonce;
            assert_eq!(call.to, [book; 64]);
            assert!(call.send_body(0).is_ok());
            assert_eq!(
                call.body,
                json!({"provider":format!("sha256 {}",hex::encode([provider;32]))})
            );
            feed.push(vec![event(
                [book; 64],
                "tee.offer.deleted",
                json!({
                    "seller_wallet":hex::encode(WALLET),"provider":hex::encode([provider;32])
                }),
            )]);
        }
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(run, answers)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::Identity(_))));
}

/// Withdraws the offer of `model` at `ENDPOINT` with a client that starts now.
async fn withdraw_now(
    miner: &Arc<Miner>,
    feed: &Arc<Feed>,
    owner: &SigningKey,
) -> Result<Option<SellerClient>, Error> {
    let mut config = config(owner, json!({}));
    config.restore = Some(miner.state().binding.clone());
    let vendor = Arc::new(Renewing::default());
    let pair = ("model", ENDPOINT);
    SellerClient::connect_to_withdraw(config, feed.clone(), vendor, miner.clone(), pair).await
}

fn stored_offer(miner: &Value) -> Event {
    event(
        [0x42; 64],
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(WALLET),"miner_pubkey":miner,
            "provider":hex::encode(Sha256::digest(ENDPOINT)),"expires_at":snp::NOW + 100}),
    )
}

/// M 3.1, C1: events that were missing and come later take their own place: an older offer,
/// deletion or registration replaces no newer one, and a deletion holds for its own offer.
#[test]
fn events_that_were_missing_take_their_own_place() {
    let offer = |name: &str, signed_at: u64| {
        let mut offer = stored_offer(&json!("aa"));
        offer.data["signed_at"] = json!(signed_at);
        event(offer.source, name, offer.data)
    };
    let registration = |miner: &str, block_time| Event {
        block_time,
        ..event(
            WALLET,
            "tee.registration_v2",
            json!({"miner_pubkey":miner,"expires_at":snp::NOW + 100}),
        )
    };
    let (stored, deleted) = ("tee.offer.stored", "tee.offer.deleted");
    let mut view = View::default();
    let mut held = |events: &[Event]| {
        view.observe(events, 0, &WALLET, None);
        let offer = view.offers.values().next().unwrap();
        (offer.name.clone(), offer.data["signed_at"].as_u64())
    };
    assert_eq!(held(&[offer(stored, 20)]), (stored.into(), Some(20)));
    let late = [offer(stored, 10), offer(deleted, 10)];
    assert_eq!(held(&late), (stored.into(), Some(20)));
    assert_eq!(held(&[offer(deleted, 20)]), (deleted.into(), Some(20)));
    assert_eq!(held(&[offer(stored, 20)]), (deleted.into(), Some(20)));
    assert_eq!(held(&[offer(stored, 30)]), (stored.into(), Some(30)));

    view.observe(&[registration("old", 10)], 0, &WALLET, None);
    assert_eq!(view.registration(&WALLET, "old"), Some(snp::NOW + 100));
    let new = [registration("new", 30)];
    view.observe(&new, 0, &WALLET, None);
    view.observe(&[registration("old", 20)], 0, &WALLET, None);
    assert_eq!(view.events.last().unwrap().data["miner_pubkey"], "new");
    assert_eq!(view.registration(&WALLET, "old"), None);
    assert_eq!(view.registration(&WALLET, "new"), Some(snp::NOW + 100));
}

/// M B3: the offer of a miner that is gone leaves the Book with the wallet's call alone, whether
/// its address is silent or another miner is there; the other offers stay.
#[tokio::test]
async fn b3_a_client_started_after_its_miner_is_gone_withdraws_the_offer() {
    for silent in [true, false] {
        let (miner, feed, owner) = replaced_feed().await;
        miner.state().offline = silent;
        let key = miner.state().binding["miner_pubkey"].clone();
        feed.push(vec![stored_offer(&key)]);
        let run = withdraw_now(&miner, &feed, &owner);
        let deletion = async {
            let (_, call) = feed.sent("withdraw", 0).await;
            assert_eq!(call.to, [0x42; 64]);
            let provider = hex::encode(Sha256::digest(ENDPOINT));
            assert_eq!(call.body, json!({"provider":format!("sha256 {provider}")}));
            feed.push(vec![event(
                [0x42; 64],
                "tee.offer.deleted",
                json!({"seller_wallet":hex::encode(WALLET),"provider":provider}),
            )]);
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(run, deletion)
        })
        .await
        .unwrap();
        assert!(matches!(result, Ok(None)));
        assert_eq!(feed.count("withdraw"), 1);
    }
}

/// P19, W1: a withdrawal whose message was lost goes again once that message can no longer run, and
/// an offer that expired needs none.
#[tokio::test]
async fn b3_a_lost_withdrawal_goes_again_until_the_offer_is_gone() {
    use std::sync::atomic::Ordering::SeqCst;
    for lives in [100, 20_000] {
        let (miner, feed, owner) = replaced_feed().await;
        miner.state().offline = true;
        let mut offer = stored_offer(&miner.state().binding["miner_pubkey"].clone());
        offer.data["expires_at"] = json!(snp::NOW + lives);
        feed.push(vec![offer]);
        *feed.send_error.lock().unwrap() = Some(tee_seller::SendError::unknown());
        let run = withdraw_now(&miner, &feed, &owner);
        let reads = async {
            let (first, _) = feed.sent("withdraw", 0).await;
            feed.push(vec![]);
            feed.advance.store(400_000, SeqCst);
            feed.push(vec![]);
            if lives == 100 {
                return;
            }
            let (second, _) = feed.sent("withdraw", 1).await;
            assert!(second > first);
            feed.push(vec![event(
                [0x42; 64],
                "tee.offer.deleted",
                json!({"seller_wallet":hex::encode(WALLET),
                    "provider":hex::encode(Sha256::digest(ENDPOINT))}),
            )]);
        };
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(run, reads).0
        });
        assert!(matches!(ended.await, Ok(Ok(None))), "{lives}");
        assert_eq!(feed.count("withdraw"), 1 + usize::from(lives > 100));
    }
}

/// M 3.1: that no offer was read does not show that none is in the Book while events are missing.
#[tokio::test]
async fn b3_an_offer_in_missing_events_is_not_reported_as_withdrawn() {
    for missing in [true, false] {
        let (miner, feed, owner) = replaced_feed().await;
        miner.state().offline = true;
        feed.incomplete
            .store(missing, std::sync::atomic::Ordering::SeqCst);
        feed.push(vec![]);
        let ended = withdraw_now(&miner, &feed, &owner).await;
        match missing {
            true => assert!(matches!(ended, Err(Error::Refused(_)))),
            false => assert!(matches!(ended, Ok(None))),
        }
    }
}

/// A refused call does not count as a withdrawal.
#[tokio::test]
async fn b3_a_refused_withdrawal_for_a_gone_miner_is_reported() {
    let (miner, feed, owner) = replaced_feed().await;
    miner.state().offline = true;
    let key = miner.state().binding["miner_pubkey"].clone();
    feed.push(vec![stored_offer(&key)]);
    let run = withdraw_now(&miner, &feed, &owner);
    let refusal = async {
        let (nonce, call) = feed.sent("withdraw", 0).await;
        feed.push(vec![event(
            WALLET,
            "tee.call.failed",
            json!({"to":hex::encode(call.to),"nonce":nonce,"status":1801}),
        )]);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(run, refusal)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::Refused(_))));
}

/// A miner that answers takes its offer down itself: the caller gets the connected client.
#[tokio::test]
async fn b3_a_miner_that_answers_is_connected_for_its_withdrawal() {
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let owner = SigningKey::generate(&mut OsRng);
    drop(connect(&miner, &feed, &owner).await.unwrap());
    feed.push(Vec::new());
    let client = withdraw_now(&miner, &feed, &owner).await.unwrap();
    assert!(client.is_some());
    assert_eq!(feed.count("withdraw"), 0);
}

#[tokio::test]
async fn replacement_newer_registration_leaves_the_wallet_alone() {
    let (miner, feed, owner) = replaced_feed().await;
    feed.push(vec![event(
        WALLET,
        "tee.registration_v2",
        json!({"miner_pubkey":hex::encode([9;32])}),
    )]);
    assert!(matches!(
        connect(&miner, &feed, &owner).await,
        Err(Error::Identity(_))
    ));
    assert!(feed.sends.lock().unwrap().is_empty());
}

#[tokio::test]
async fn replacement_retries_the_same_book_on_replay_and_skips_a_final_refusal() {
    let (miner, feed, owner) = replaced_feed().await;
    *feed.send_error.lock().unwrap() = Some(tee_seller::SendError::Refused("NonceReplay".into()));
    let run = connect(&miner, &feed, &owner);
    let outcomes = async {
        let (stale, original) = feed.sent("withdraw", 0).await;
        feed.advance.store(10, std::sync::atomic::Ordering::SeqCst);
        feed.push(vec![]);
        let (first, call) = feed.sent("withdraw", 1).await;
        assert!(first > stale);
        assert_eq!(call.to, original.to);
        assert_eq!(call.body, original.body);
        feed.push(vec![event(
            WALLET,
            "tee.call.failed",
            json!({"to":hex::encode(call.to),"nonce":first,"status":1801}),
        )]);
        let (second, _) = feed.sent("withdraw", 2).await;
        assert!(second > first);
        feed.push(vec![
            event(
                WALLET,
                "tee.registration_v2",
                json!({"miner_pubkey":hex::encode([9;32])}),
            ),
            event(
                [1; 64],
                "tee.offer.deleted",
                json!({"seller_wallet":hex::encode(WALLET),"provider":hex::encode([2;32])}),
            ),
        ]);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(run, outcomes)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(Error::Identity(_))));
    assert_eq!(feed.sends.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn replacement_only_a_changed_peer_key_starts_cleanup() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let mut client = connect(&miner, &feed, &owner).await.unwrap();
    let key = hex::encode(miner.sign.verifying_key().to_bytes());
    let offer = event(
        [5; 64],
        "tee.offer.stored",
        json!({"seller_wallet":hex::encode(WALLET),"miner_pubkey":key,
 "provider":hex::encode([6;32]),"expires_at":snp::NOW+100}),
    );
    feed.push(vec![offer]);
    client.status().await.unwrap();
    client.finish_replacement().await;
    miner.state().offline = true;
    assert!(matches!(client.status().await, Err(Error::Unavailable(_))));
    client.finish_replacement().await;
    assert!(!feed
        .sends
        .lock()
        .unwrap()
        .iter()
        .any(|(_, call)| call.method == "withdraw"));
    miner.state().offline = false;
    miner.state().connection_spki = Some([0x79; 32]);
    assert!(matches!(client.status().await, Err(Error::Identity(_))));
    let finish = client.finish_replacement();
    let outcome = async {
        feed.push(vec![]);
        let (nonce, call) = feed.sent("withdraw", 0).await;
        assert_eq!(call.to, [5; 64]);
        feed.push(vec![event(
            WALLET,
            "tee.call.failed",
            json!({"to":hex::encode(call.to),"nonce":nonce,"status":1801}),
        )]);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(finish, outcome)
    })
    .await
    .unwrap();
}

/// The miner until it is offline, then real HTTPS to `closed`, a port that nobody listens on.
struct Moved(Arc<Miner>, SocketAddr);
#[async_trait]
impl OperatorApi for Moved {
    async fn request(
        &self,
        at: SocketAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        if !self.0.state().offline {
            return self.0.request(at, method, path, body).await;
        }
        let https = crate::Https::new()?;
        https.request(self.1, method, path, body).await
    }
}

const SAME_SERVER: &str = "203.0.113.7:24271";
const OTHER_SERVER: &str = "203.0.113.8:8700";

/// The `deploy.success` of `order` for this wallet, whose machine is at `at`.
fn delivered(order: u64, at: &str) -> Event {
    let reader = SigningKey::from_bytes(&wallet_key()).verifying_key();
    let at = at.parse().unwrap();
    let sealed = address::seal(&reader.to_bytes(), address::ANSWER, &WALLET, at).unwrap();
    let data = json!({"order":order,"wallet":hex::encode(WALLET),
        "operator":hex::encode([0x54; 32]),"address":hex::encode(sealed)});
    event([0x53; 64], "deploy.success", data)
}

/// Facts that name no later machine of this wallet: another wallet's or operator's order, a
/// recheck, the own order again, another contract and a failed attempt.
fn no_later_machine() -> Vec<Event> {
    let with = |name: &str, value: Value| {
        let mut event = delivered(12, SAME_SERVER);
        event.data[name] = value;
        event
    };
    let mut foreign = delivered(12, SAME_SERVER);
    foreign.source = [0x52; 64];
    let mut failed = with("kind", json!(1));
    failed.name = "deploy.result".into();
    vec![
        with("wallet", json!(hex::encode([0x59; 64]))),
        with("operator", json!(hex::encode([0x59; 32]))),
        delivered(0, SAME_SERVER),
        delivered(7, SAME_SERVER),
        foreign,
        failed,
    ]
}

fn registered(miner: &str) -> Event {
    let data = json!({"miner_pubkey":miner,"expires_at":snp::NOW + 100});
    event(WALLET, "tee.registration_v2", data)
}

/// The seller of the machine of order 7 with an offer at the Book `[5; 64]` and its registration.
struct Sold {
    miner: Arc<Miner>,
    feed: Arc<Feed>,
    client: SellerClient,
    key: String,
    reads: u64,
}

impl Sold {
    async fn new() -> Self {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap();
        drop(closed);
        let owner = SigningKey::generate(&mut OsRng);
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        feed.push(Vec::new());
        let api = Arc::new(Moved(miner.clone(), port));
        let mut config = config(&owner, json!({}));
        config.seller.wallet_key = Zeroizing::new(hex::encode(wallet_key()).into_bytes());
        let vendor = Arc::new(Renewing::default());
        let client = SellerClient::connect(config, feed.clone(), vendor, api);
        let client = client.await.unwrap();
        let key = hex::encode(miner.sign.verifying_key().to_bytes());
        let mut offer = stored_offer(&json!(key));
        offer.source = [5; 64];
        let first = vec![registered(&key), offer];
        let mut sold = Self {
            miner,
            feed,
            client,
            key,
            reads: 0,
        };
        sold.read(first).await;
        sold
    }

    /// The client has read `events`.
    async fn read(&mut self, events: Vec<Event>) {
        self.feed.push(events);
        self.reads += 1;
        let advance = self.reads * 1000;
        self.feed
            .advance
            .store(advance, std::sync::atomic::Ordering::SeqCst);
        self.feed.push(Vec::new());
        let seen = async {
            while self.client.view().block_ms < snp::NOW * 1000 + advance {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        let soon = std::time::Duration::from_secs(5);
        tokio::time::timeout(soon, seen).await.unwrap();
    }

    /// Some requests without an answer change nothing, and the miner that answers goes on.
    async fn goes_on(&mut self) {
        self.miner.state().offline = true;
        for _ in 0..3 {
            let status = self.client.status().await;
            assert!(matches!(status, Err(Error::Unavailable(_))), "{status:?}");
        }
        self.client.finish_replacement().await;
        self.miner.state().offline = false;
        self.client.status().await.unwrap();
        assert_eq!(self.feed.count("withdraw"), 0);
    }
}

/// W6, V10, B3: the next machine of the wallet is on the same server at another port, so the old
/// address only refuses. The client knows it from that order and takes the offer down.
#[tokio::test]
async fn replacement_on_the_same_server_is_known_from_the_later_order() {
    let mut sold = Sold::new().await;
    sold.read(no_later_machine()).await;
    sold.goes_on().await;
    sold.miner.state().offline = true;
    sold.read(vec![delivered(12, SAME_SERVER)]).await;
    let status = sold.client.status().await;
    let replaced = Err(Error::Identity(crate::operator::REPLACED.into()));
    assert_eq!(status, replaced);
    let feed = sold.feed.clone();
    let finish = sold.client.finish_replacement();
    let deletion = async {
        feed.push(Vec::new());
        let (_, call) = feed.sent("withdraw", 0).await;
        assert_eq!(call.to, [5; 64]);
        let provider = hex::encode(Sha256::digest(ENDPOINT));
        let gone = json!({"seller_wallet":hex::encode(WALLET),"provider":provider});
        feed.push(vec![event([5; 64], "tee.offer.deleted", gone)]);
    };
    let both = async { tokio::join!(finish, deletion) };
    let soon = std::time::Duration::from_secs(5);
    tokio::time::timeout(soon, both).await.unwrap();
    assert_eq!(feed.count("withdraw"), 1);
}

/// P3, T §6.2: the next machine on another server ends nothing, also with the keys of this miner and
/// also when a further order takes this server; the registration of another key ends the client, and
/// the offers are then left to the seller program of that miner.
#[tokio::test]
async fn replacement_on_another_server_is_known_from_its_registration() {
    let mut sold = Sold::new().await;
    sold.read(vec![delivered(12, OTHER_SERVER)]).await;
    sold.goes_on().await;
    sold.read(vec![registered(&sold.key)]).await;
    sold.goes_on().await;
    sold.read(vec![delivered(13, SAME_SERVER)]).await;
    sold.goes_on().await;
    sold.read(vec![registered(&hex::encode([9; 32]))]).await;
    let status = sold.client.status().await;
    let registered = Err(Error::Identity(crate::operator::REGISTERED.into()));
    assert_eq!(status, registered);
    sold.feed.push(Vec::new());
    let soon = std::time::Duration::from_secs(5);
    tokio::time::timeout(soon, sold.client.finish_replacement())
        .await
        .unwrap();
    assert_eq!(sold.feed.count("withdraw"), 0);
}

/// P3: the registration of the machine before this one, also a renewal of it, replaces no miner
/// that did not register yet.
#[test]
fn replacement_needs_a_registration_after_the_own_one() {
    let owner = SigningKey::generate(&mut OsRng);
    let seller = config(&owner, json!({})).seller;
    let (own, other) = (hex::encode([1; 32]), hex::encode([2; 32]));
    let named = |keys: &[&str]| {
        let events: Vec<Event> = keys.iter().map(|key| registered(key)).collect();
        seller.replaced(Some([1; 32]), &events)
    };
    assert_eq!(named(&[&other, &other]), None);
    assert_eq!(named(&[&other, &own]), None);
    let replaced = Some(crate::operator::REGISTERED);
    assert_eq!(named(&[&other, &own, &other]), replaced);
    // A miner that the owner did not bind yet.
    let mut seller = seller;
    seller.wallet_key = Zeroizing::new(hex::encode(wallet_key()).into_bytes());
    let unbound = |event| seller.replaced(None, &[registered(&other), event]);
    assert_eq!(unbound(delivered(12, OTHER_SERVER)), None);
    let replaced = Some(crate::operator::REPLACED);
    assert_eq!(unbound(delivered(12, SAME_SERVER)), replaced);
}

/// A client of the replaced machine of order 7 that starts at a silent address.
async fn started(miner: &Arc<Miner>, feed: &Arc<Feed>, owner: &SigningKey) -> Error {
    feed.push(Vec::new());
    let mut config = config(owner, json!({}));
    config.seller.wallet_key = Zeroizing::new(hex::encode(wallet_key()).into_bytes());
    config.restore = Some(miner.state().binding.clone());
    let vendor = Arc::new(Renewing::default());
    let client = SellerClient::connect(config, feed.clone(), vendor, miner.clone()).await;
    client.err().unwrap()
}

/// W6, B3: a client that starts after the replacement asks a silent address until it reads the later
/// order on the same server, then takes the three live offers down and ends.
#[tokio::test]
async fn replacement_restart_at_a_silent_address_ends_with_the_later_order() {
    let (miner, feed, owner) = replaced_feed().await;
    miner.state().offline = true;
    let run = started(&miner, &feed, &owner);
    let answers = async {
        feed.push(no_later_machine());
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        assert_eq!(feed.count("withdraw"), 0);
        feed.push(vec![delivered(12, SAME_SERVER)]);
        feed.push(Vec::new());
        for (i, (book, provider)) in [(1, 1), (1, 2), (2, 1)].into_iter().enumerate() {
            let (_, call) = feed.sent("withdraw", i).await;
            assert_eq!(call.to, [book; 64]);
            let gone = json!({"seller_wallet":hex::encode(WALLET),
                "provider":hex::encode([provider;32])});
            feed.push(vec![event([book; 64], "tee.offer.deleted", gone)]);
        }
    };
    let both = async { tokio::join!(run, answers) };
    let (error, ()) = tokio::time::timeout(std::time::Duration::from_secs(20), both)
        .await
        .unwrap();
    assert_eq!(error, Error::Identity(crate::operator::REPLACED.into()));
}

/// P3: at the start too, a machine on another server ends nothing before its registration, and
/// the client then leaves the offers alone.
#[tokio::test]
async fn replacement_restart_with_a_machine_on_another_server_waits_for_its_registration() {
    let (miner, feed, owner) = replaced_feed().await;
    miner.state().offline = true;
    let run = started(&miner, &feed, &owner);
    let answers = async {
        feed.push(vec![delivered(12, OTHER_SERVER)]);
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        let asked = miner.state().requests.len();
        feed.push(vec![registered(&hex::encode([9; 32]))]);
        feed.push(Vec::new());
        feed.push(Vec::new());
        asked
    };
    let both = async { tokio::join!(run, answers) };
    let (error, asked) = tokio::time::timeout(std::time::Duration::from_secs(20), both)
        .await
        .unwrap();
    assert!(asked > 1);
    assert_eq!(error, Error::Identity(crate::operator::REGISTERED.into()));
    assert_eq!(feed.count("withdraw"), 0);
}

/// Starts a grant of `endpoint` whose next answer is `next` and returns once the miner has it.
async fn granting(
    miner: &Arc<Miner>,
    client: &Arc<SellerClient>,
    endpoint: &'static str,
    key: &str,
    next: Next,
) -> tokio::task::JoinHandle<Result<Vec<ModelInfo>, Error>> {
    miner.state().answers.push_back(next);
    let (client, key) = (client.clone(), Zeroizing::new(key.to_owned()));
    let grant = tokio::spawn(async move { client.set_provider(endpoint, Some(key)).await });
    while !miner.state().answers.is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    grant
}

/// T §9.4: while the miner does not answer a grant, whose provider is silent, the client renews
/// the collateral, sells, withdraws and reads its offers.
#[tokio::test]
async fn a_grant_without_an_answer_holds_no_other_work_of_the_client() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    configs(&miner, 1).await;
    let grant = granting(&miner, &client, OTHER_ENDPOINT, "key", Next::Hang).await;
    let work = async {
        client
            .sell(sale("m1", ENDPOINT, [3, 2, 5], 1))
            .await
            .unwrap();
        feed.push(vec![event(VERIFIER, "tee.code.selected", json!({}))]);
        let renewed_config = configs(&miner, 3).await.pop().unwrap();
        assert_eq!(renewed_config["collateral"], json!(renewed()));
        client.withdraw("m1", ENDPOINT).await.unwrap();
        let _ = client.offers().await;
    };
    let work = tokio::time::timeout(std::time::Duration::from_secs(20), work);
    work.await.expect("the open grant holds the client");
    assert!(!grant.is_finished());
    grant.abort();
}

/// T §9.4: a later secret can reach the miner before a grant, which then refuses the grant's
/// lower sequence: the client sends the grant again under the next one.
#[tokio::test]
async fn a_grant_that_a_later_secret_overtook_is_sent_again() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    configs(&miner, 1).await;
    let late = Next::Late(409, "stale_seq");
    let grant = granting(&miner, &client, ENDPOINT, "key", late).await;
    let sell = client.sell(sale("m1", ENDPOINT, [3, 2, 5], 1));
    let sell = tokio::time::timeout(std::time::Duration::from_secs(20), sell);
    let sold = sell.await.expect("the open grant holds the sale").unwrap();
    grant.await.unwrap().unwrap();
    let grants = miner.secrets(ENDPOINT);
    assert_eq!(grants.len(), 1);
    assert_eq!(Some(grants[0].0), sold.accepted.map(|seq| seq + 1));
}

/// T §9.4: the newer of two overlapping grants of one endpoint stays: the older one, refused
/// for its lower sequence, is not sent again.
#[tokio::test]
async fn an_older_grant_never_replaces_a_newer_one_of_its_endpoint() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    configs(&miner, 1).await;
    let late = Next::Late(409, "stale_seq");
    let older = granting(&miner, &client, ENDPOINT, "older", late).await;
    let newer = client.set_provider(ENDPOINT, Some(Zeroizing::new("newer".into())));
    let newer = tokio::time::timeout(std::time::Duration::from_secs(20), newer);
    newer.await.expect("the older grant holds it").unwrap();
    let older = older.await.unwrap();
    assert!(matches!(older, Err(Error::Refused(text)) if text == "409 stale_seq"));
    let grants = miner.secrets(ENDPOINT);
    assert_eq!(grants.len(), 1);
    let grant: Value = serde_json::from_slice(&grants[0].1).unwrap();
    assert_eq!(grant["api_key"], "newer");
}

/// T §9.4: a refusal that arrives after a later accepted secret gives no sequence back: the
/// miner's `last_seq` is that later one.
#[tokio::test]
async fn a_late_refusal_of_a_grant_keeps_the_later_sequence() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    configs(&miner, 1).await;
    let late = Next::Late(400, "bad_secret");
    let grant = granting(&miner, &client, ENDPOINT, "key", late).await;
    let sell = client.sell(sale("m1", ENDPOINT, [3, 2, 5], 1));
    let sell = tokio::time::timeout(std::time::Duration::from_secs(20), sell);
    let sold = sell.await.expect("the open grant holds the sale").unwrap();
    assert!(matches!(grant.await.unwrap(), Err(Error::Invalid(_))));
    let withdrawn = client.withdraw("m1", ENDPOINT).await.unwrap();
    assert_eq!(withdrawn.accepted, sold.accepted.map(|seq| seq + 1));
}

#[tokio::test]
async fn lost_configuration_releases_its_nonce_after_proof() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let wanted = sandbox_settings();
    let first = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    client.view().block_ms = tee_seller::expire_at(nonce) * 1000;
    assert!(matches!(
        client.configure_sandboxes(wanted).await,
        Err(Error::Unresolved(_))
    ));
    client.view().block_ms += 1000;
    assert!(matches!(
        client.configure_sandboxes(wanted).await,
        Err(Error::Refused(_))
    ));
    assert_eq!(client.status().await.unwrap().sandbox_pending_nonce, None);
}

/// M 3.1: `connect` reads per block until the machine of the paid order is delivered.
#[tokio::test]
async fn connect_awaits_the_paid_machine_per_block() {
    use std::sync::atomic::Ordering::SeqCst;
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    feed.push(Vec::new());
    let mut config = config(&owner, json!({}));
    config.seller.address = None;
    config.seller.wallet_key = Zeroizing::new(hex::encode(wallet_key()).into_bytes());
    let connected = tokio::spawn({
        let (miner, feed) = (miner.clone(), feed.clone());
        SellerClient::connect(config, feed, Arc::new(Synthetic), miner)
    });
    let soon = std::time::Duration::from_secs(5);
    let hurried = async {
        while !feed.waiting.load(SeqCst) {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(soon, hurried).await.unwrap();
    let reader = SigningKey::from_bytes(&wallet_key()).verifying_key();
    let at = SocketAddr::new(IP.parse().unwrap(), 8700);
    let sealed = address::seal(&reader.to_bytes(), address::ANSWER, &WALLET, at).unwrap();
    let delivered = json!({"order":7,"wallet":hex::encode(WALLET),
        "operator":hex::encode([0x54; 32]),"deploy_cert":hex::encode([0x5a; 220]),
        "address":hex::encode(sealed)});
    feed.push(vec![event([0x53; 64], "deploy.success", delivered)]);
    let client = tokio::time::timeout(soon, connected).await.unwrap();
    let _client = client.unwrap().unwrap();
    assert!(!feed.waiting.load(SeqCst));
}

#[tokio::test]
async fn rotation_updates_only_the_signer_of_the_bound_wallet() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    drop(connect(&miner, &feed, &owner).await.unwrap());
    *feed.authority.lock().unwrap() = None;
    drop(connect(&miner, &feed, &owner).await.unwrap());
    assert_eq!(miner.secrets("seller/wallet").len(), 1);
    let replacement = [0x88; 32];
    *feed.authority.lock().unwrap() = Some(replacement);
    let client = connect(&miner, &feed, &owner).await.unwrap();
    assert!(client
        .status()
        .await
        .unwrap()
        .signing_status
        .contains("paused"));
    client
        .refresh_wallet_key(Zeroizing::new(replacement.to_vec()))
        .await
        .unwrap();
    assert!(client
        .status()
        .await
        .unwrap()
        .signing_status
        .contains("active"));
    let secrets = miner.secrets("seller/wallet");
    assert_eq!(secrets.len(), 2);
    assert_eq!(secrets[1].1, [[0x77; 32], replacement].concat());
    assert_eq!(
        miner
            .state()
            .requests
            .iter()
            .filter(|r| r.1 == "/v1/operator")
            .count(),
        1
    );
}

/// W1, T §9.4: one refused read of the Wallet, whichever it is, does not leave the miner without
/// its key.
#[tokio::test]
async fn a_refused_wallet_read_does_not_leave_the_miner_without_its_key() {
    use std::sync::atomic::Ordering::SeqCst;
    let owner = SigningKey::generate(&mut OsRng);
    for refused in 2..=4 {
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        feed.refused_binding.store(refused, SeqCst);
        let client = connect(&miner, &feed, &owner).await.unwrap();
        for _ in 0..3 {
            let key = Zeroizing::new(wallet_key().to_vec());
            let _ = client.refresh_wallet_key(key).await;
        }
        assert!(feed.bindings.load(SeqCst) > refused);
        assert_eq!(miner.secrets("seller/wallet").len(), 1, "read {refused}");
        let status = client.status().await.unwrap();
        assert_eq!(status.signing_status, "operational key active");
    }
}

/// W1: the key that the owner installs after the start of the client reaches the miner once, and
/// until then the client does not call it active.
#[tokio::test]
async fn a_key_installed_after_the_start_reaches_the_miner() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    *feed.authority.lock().unwrap() = None;
    let client = connect(&miner, &feed, &owner).await.unwrap();
    *feed.authority.lock().unwrap() = Some(wallet_key());
    let status = client.status().await.unwrap();
    assert!(status.signing_status.contains("paused"));
    for _ in 0..3 {
        client
            .refresh_wallet_key(Zeroizing::new(wallet_key().to_vec()))
            .await
            .unwrap();
    }
    assert_eq!(miner.secrets("seller/wallet").len(), 1);
    let status = client.status().await.unwrap();
    assert_eq!(status.signing_status, "operational key active");
}
