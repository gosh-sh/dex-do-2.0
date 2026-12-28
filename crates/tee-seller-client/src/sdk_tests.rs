//! The seller SDK against a scripted operator API that serves the verifier's synthetic SNP
//! evidence (never hardware evidence) and a scripted chain (T §§9, 14; P2; GOSH Sandbox §1).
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
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tee_miner_verifier as verifier;
use tee_miner_verifier::{Collateral, EvidenceEnvelope};
use tee_seller::{Chain, ChainUpdate, Event, WalletCall};
use zeroize::Zeroizing;

#[allow(dead_code)]
#[path = "../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod snp;

#[path = "mining_tests.rs"]
mod mining;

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
    /// The SPKI the connection reports, when it differs from the manifest's.
    connection_spki: Mutex<Option<[u8; 32]>>,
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
}

#[derive(Default)]
struct MinerState {
    offline: bool,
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
}

impl Miner {
    fn new() -> Self {
        Self {
            sign: SigningKey::generate(&mut OsRng),
            kem: X25519HkdfSha256::gen_keypair(&mut OsRng),
            spki: [0x77; 32],
            connection_spki: Mutex::new(None),
            state: Mutex::default(),
        }
    }
    fn state(&self) -> std::sync::MutexGuard<'_, MinerState> {
        self.state.lock().unwrap()
    }
    fn manifest(&self) -> Vec<u8> {
        use hpke::Serializable;
        let (operator, wallet) = {
            let state = self.state();
            (state.operator.map(hex::encode), state.seller_wallet)
        };
        let seller = match wallet {
            Some(key) => json!({"wallet_ed25519":hex::encode(key)}),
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
            "seller/wallet" => state.wallet_seq = Some(seq),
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
        _: IpAddr,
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
        let spki_sha256 = Some(self.connection_spki.lock().unwrap().unwrap_or(self.spki));
        let ok = |body: Value| Answer {
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
            spki_sha256,
        };
        match path {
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
    updates: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<Event>>>,
    feed: tokio::sync::mpsc::UnboundedSender<Vec<Event>>,
    sends: Mutex<Vec<(u64, WalletCall)>>,
    /// K1: the wallet address the adapter derives from the wallet key; `None` derives none.
    address: Mutex<Option<[u8; 64]>>,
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
}

impl Feed {
    fn new() -> Arc<Self> {
        let (feed, updates) = tokio::sync::mpsc::unbounded_channel();
        Arc::new(Self {
            updates: tokio::sync::Mutex::new(updates),
            feed,
            sends: Mutex::default(),
            address: Mutex::default(),
            balance: Mutex::default(),
            send_wait: Mutex::default(),
            send_error: Mutex::default(),
            advance: Default::default(),
            queue_seen: tokio::sync::Notify::new(),
            queue_refusal: Mutex::default(),
            no_service: false.into(),
            failing: 0.into(),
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
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        wallet.try_into().map_err(|_| "a 32-byte key".into())
    }
    fn wallet_address(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
        *self.address.lock().unwrap()
    }
    fn book_address(&self, _: &str) -> Option<[u8; 64]> {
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
        let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
            block_time_ms: snp::NOW * 1000 + self.advance.load(SeqCst),
        })
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        Err("unused".into())
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        let sandbox = call.method == "sandbox.configure";
        let wait = sandbox
            .then(|| self.send_wait.lock().unwrap().take())
            .flatten();
        self.sends.lock().unwrap().push((nonce_ms, call));
        if let Some(wait) = wait {
            wait.notified().await;
        }
        let error = sandbox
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
        market_package_vector: [0x61; 352],
        service_package: [0x62; 32],
        order_package: [0x63; 32],
        sponsor: [0; 64],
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
            address: Some(IP.parse().unwrap()),
            verifier_wasm: None,
        },
        network: NETWORK,
        owner: owner.clone(),
        policy: snp::policy(RELEASE),
        sandbox: Some(release()),
        restore: None,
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
        prices,
        slots,
        context_length: None,
    }
}

fn pair(prices: [u64; 3], slots: u32) -> Value {
    json!({"prices":prices,"deals":slots})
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
    assert_eq!(miner.secrets("seller/wallet"), [(1, wallet_key().to_vec())]);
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
    let other_spki = Miner {
        connection_spki: Mutex::new(Some([0x78; 32])),
        ..Miner::new()
    };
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
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    feed.push(Vec::new());
    let mut untrusted = config(&owner, json!({}));
    untrusted.policy = snp::policy([0x22; 32]);
    untrusted.policy.snp.uki[0].measurement = [0x43; 48];
    let refused = SellerClient::connect(untrusted, feed, Arc::new(Synthetic), miner.clone()).await;
    assert!(matches!(refused, Err(Error::Identity(_))));
    assert!(miner.state().secrets.is_empty());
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
/// not sent again, and no later `config` overwrites it until the miner's status resolves it.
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
    // A lost answer of a request the miner did not accept leaves its outcome unknown: no
    // later `config` goes out.
    let before = miner.state().secrets.len();
    miner.state().answers.push_back(Next::LostRefused);
    let lost = client.sell(sale("m5", ENDPOINT, [2, 2, 2], 1)).await;
    assert!(matches!(lost, Err(Error::Unresolved(_))));
    let blocked = client.withdraw("m4", ENDPOINT).await;
    assert!(matches!(blocked, Err(Error::Unresolved(_))));
    let requests = miner
        .state()
        .requests
        .iter()
        .filter(|r| r.1 == "/v1/secrets")
        .count();
    assert_eq!(miner.state().secrets.len(), before);
    assert_eq!(requests, before + 2);
}

/// GOSH Sandbox §1, Interfaces §2, M G11, P19: the seller wallet sends `sandbox.configure` once
/// to its own service; the committed `configured` is the result and a refusal of its nonce is
/// reported; nothing is sent again.
#[tokio::test]
async fn configure_sandboxes_reports_the_committed_configuration_or_the_refusal() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let wanted = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
        slots: 1,
    };
    let configure = |config| {
        let client = client.clone();
        tokio::spawn(async move { client.configure_sandboxes(config).await })
    };
    let done = configure(wanted);
    let (nonce, call) = feed.sent("sandbox.configure", 0).await;
    assert_eq!(call.to, service);
    use sandbox_records::Record as _;
    let configured = json!({"enabled":1,"min_price_per_minute":"5",
        "profile":hex::encode(wanted.profile.to_canonical()),"slots":1,"sandbox_nonce":nonce});
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        event(service, "tee.sandbox.configured", configured),
    ]);
    assert_eq!(done.await.unwrap(), Ok(wanted));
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
    let invalid = json!({"enabled":2,"min_price_per_minute":"5","slots":1});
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
                "prices":hex::encode([3u64, 2, 5].into_iter().flat_map(u64::to_be_bytes).collect::<Vec<_>>()),
                "context_length":4096,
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
                        prices: [3, 2, 5],
                        context_length: Some(4096),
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
    let prices: Vec<_> = [3u64, 2, 5]
        .into_iter()
        .flat_map(u64::to_be_bytes)
        .collect();
    feed.push(vec![
        event(
            [0x42; 64],
            "tee.offer.stored",
            json!({
                "seller_wallet":hex::encode(WALLET),
                "miner_pubkey":hex::encode(miner.sign.verifying_key().to_bytes()),
                "provider":hex::encode(sha2::Sha256::digest(ENDPOINT.as_bytes())),
                "prices":hex::encode(prices),
                "context_length":4096,
                "expires_at":snp::NOW + 100,
            }),
        ),
        event(
            WALLET,
            "tee.registration",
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
                min_price_per_minute: 5,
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
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let enabled = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
        slots: 1,
    };
    let disabled = SandboxConfigure {
        enabled: false,
        ..enabled
    };
    use sandbox_records::Record as _;
    let configured = |config: SandboxConfigure, nonce: u64| {
        let data = json!({"enabled":u64::from(config.enabled),
            "min_price_per_minute":config.min_price_per_minute.to_string(),
            "profile":hex::encode(config.profile.to_canonical()),"slots":config.slots,"sandbox_nonce":nonce});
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
        configured(enabled, nonce - 1),
        sandbox_sent(service, nonce, disabled),
    ]);
    while client.status().await.unwrap().sandbox != Some(enabled) {
        pause().await;
    }
    pause().await;
    feed.push(Vec::new());
    pause().await;
    feed.push(vec![configured(disabled, nonce)]);
    assert_eq!(done.await.unwrap(), Ok(disabled));
}

/// GOSH Sandbox §1, §5 (review S4): the events that connect reads before the client's own view
/// starts are part of that view.
#[tokio::test]
async fn the_events_read_while_connecting_are_in_the_view() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let committed = SandboxConfigure {
        enabled: true,
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        min_price_per_minute: 5,
        slots: 1,
    };
    use sandbox_records::Record as _;
    let configured = json!({"enabled":1,"min_price_per_minute":"5",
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
    miner.state().attest_refusals = [(503, "not_ready"), (500, "internal")].into();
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
    let error = Error::Unavailable("POST /v1/attest answered 500 Internal Server Error".into());
    assert_eq!(failed.err(), Some(error));
    let proof = kept.lock().unwrap().take();
    assert_eq!(proof.as_ref(), Some(&miner.state().binding));
    feed.push(Vec::new());
    let mut restoring = config(&owner, json!({}));
    restoring.restore = proof;
    let restored = SellerClient::connect(restoring, feed, Arc::new(Synthetic), miner.clone());
    assert!(restored.await.unwrap().status().await.unwrap().owner_bound);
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
        min_price_per_minute: 5,
        slots: 1,
    }
}

fn sandbox_configured(service: [u8; 64], config: SandboxConfigure, nonce: Option<u64>) -> Event {
    use sandbox_records::Record as _;
    event(
        service,
        tee_seller::sandbox::CONFIGURED,
        json!({"enabled":u64::from(config.enabled),"min_price_per_minute":config.min_price_per_minute.to_string(),
            "profile":hex::encode(config.profile.to_canonical()),"slots":config.slots,"sandbox_nonce":nonce}),
    )
}

fn sandbox_sent(service: [u8; 64], nonce: u64, config: SandboxConfigure) -> Event {
    use sandbox_records::Record as _;
    event(
        WALLET,
        "tee.wallet.sent",
        json!({"nonce":nonce,"to":hex::encode(service),"sandbox_configure":true,
            "sandbox_config":hex::encode(config.to_canonical())}),
    )
}

#[tokio::test]
async fn a_cancelled_sandbox_configuration_is_not_resubmitted() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
        sandbox_configured(service, wanted, Some(nonce)),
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
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
        sandbox_configured(service, wanted, Some(nonce)),
    ]);
    assert_eq!(done.await.unwrap(), Ok(wanted));
}

/// The client sends `wanted` as its `n`-th configuration and the service commits it.
async fn configures(client: &Arc<SellerClient>, feed: &Feed, wanted: SandboxConfigure, n: usize) {
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
        sandbox_configured(service, wanted, Some(nonce)),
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
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
        min_price_per_minute: 9,
        ..wanted
    };
    feed.push(vec![
        sandbox_sent(service, first, wanted),
        sandbox_sent(service, first + 1, other),
        sandbox_configured(service, other, Some(first + 1)),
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
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let (lost, wanted) = (snp::NOW * 1000, sandbox_settings());
    feed.push(vec![sandbox_sent(service, lost, wanted)]);
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let status = client.status().await.unwrap();
    assert_eq!(status.sandbox_pending_nonce, Some(lost));
    configures(&client, &feed, wanted, 0).await;
    assert!(feed.sent("sandbox.configure", 0).await.0 > lost);
}

#[tokio::test]
async fn an_indistinguishable_sandbox_effect_does_not_confirm_our_nonce() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let wanted = sandbox_settings();
    let done = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    feed.push(vec![
        sandbox_sent(service, nonce - 1, wanted),
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted, None),
    ]);
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), done).await;
    assert!(matches!(result, Ok(Ok(Err(Error::Unresolved(_))))));
    assert_eq!(client.status().await.unwrap().sandbox, Some(wanted));

    feed.push(vec![
        event(
            WALLET,
            "tee.call.failed",
            json!({"nonce":nonce,"to":hex::encode([0x33; 64]),"status":1005}),
        ),
        event(
            WALLET,
            "tee.call.failed",
            json!({"nonce":nonce,"to":hex::encode(service),"status":1005}),
        ),
    ]);
    let next = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let result = client.configure_sandboxes(wanted).await;
            if !matches!(result, Err(Error::Unresolved(_))) {
                break result;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(matches!(next, Ok(Err(Error::Refused(_)))));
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
        minutes: 1,
        price_per_minute: 300,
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
            json!({"delivered":1,"closed_at":161,"refund":"12"}),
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
    assert_eq!(rental.closed, Some((161, 12)));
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

/// Two independent sends have exactly the same configuration. Only their committed native
/// handler identifies the result of the call; a Service observation of the other is not ours.
#[tokio::test]
async fn sandbox_identical_configurations_require_the_original_native_nonce() {
    let owner = SigningKey::generate(&mut OsRng);
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let client = Arc::new(connect(&miner, &feed, &owner).await.unwrap());
    let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
    let wanted = sandbox_settings();
    let mut done = tokio::spawn({
        let client = client.clone();
        async move { client.configure_sandboxes(wanted).await }
    });
    let (nonce, _) = feed.sent("sandbox.configure", 0).await;
    // The earlier Service effect is visible, but its Wallet scope has not been read yet.
    feed.push(vec![
        sandbox_sent(service, nonce, wanted),
        sandbox_configured(service, wanted, Some(nonce - 1)),
    ]);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut done)
            .await
            .is_err(),
        "a different native nonce confirmed the submission"
    );
    feed.push(vec![
        sandbox_sent(service, nonce - 1, wanted),
        sandbox_configured(service, wanted, Some(nonce)),
    ]);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(1), done)
            .await
            .unwrap()
            .unwrap(),
        Ok(wanted),
    );
}

#[tokio::test]
async fn retry_config_only_after_a_new_block() {
    for reason in ["NonceReplay", "MessageExpired"] {
        let owner = SigningKey::generate(&mut OsRng);
        let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
        let client = connect(&miner, &feed, &owner).await.unwrap();
        let service = tee_seller::sandbox::service_address(&release(), &wallet_key()).unwrap();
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
            sandbox_configured(service, wanted, Some(next)),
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
#[tokio::test]
async fn replacement_terminates_status_and_secret_calls() {
    let (miner, feed) = (Arc::new(Miner::new()), Feed::new());
    let owner = SigningKey::generate(&mut OsRng);
    let client = connect(&miner, &feed, &owner).await.unwrap();
    client.status().await.unwrap();

    *miner.connection_spki.lock().unwrap() = Some([0x78; 32]);
    assert!(matches!(client.status().await, Err(Error::Identity(_))));
    assert!(matches!(
        client
            .set_provider(ENDPOINT, Some(Zeroizing::new("key".into())))
            .await,
        Err(Error::Identity(_))
    ));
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
        "tee.registration",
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

#[tokio::test]
async fn replacement_newer_registration_leaves_the_wallet_alone() {
    let (miner, feed, owner) = replaced_feed().await;
    feed.push(vec![event(
        WALLET,
        "tee.registration",
        json!({"miner_pubkey":hex::encode([9;32])}),
    )]);
    assert!(matches!(
        connect(&miner, &feed, &owner).await,
        Err(Error::Identity(_))
    ));
    assert!(feed.sends.lock().unwrap().is_empty());
}

#[tokio::test]
async fn replacement_refusal_does_not_stop_the_next_book() {
    let (miner, feed, owner) = replaced_feed().await;
    let run = connect(&miner, &feed, &owner);
    let outcomes = async {
        let (first, call) = feed.sent("withdraw", 0).await;
        feed.push(vec![event(
            WALLET,
            "tee.call.failed",
            json!({"to":hex::encode(call.to),"nonce":first,"status":1801}),
        )]);
        let (second, _) = feed.sent("withdraw", 1).await;
        assert!(second > first);
        feed.push(vec![
            event(
                WALLET,
                "tee.registration",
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
    assert_eq!(feed.sends.lock().unwrap().len(), 2);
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
    *miner.connection_spki.lock().unwrap() = Some([0x79; 32]);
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
