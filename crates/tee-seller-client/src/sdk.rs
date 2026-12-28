//! The seller SDK: one asynchronous facade for the owner of a Miner over the measured seller
//! program, the miner's operator API (T §9, §14) and this crate's client (`TEE_Market.md` P2).
//! It connects and binds the Miner, grants providers, lists the discovered models, sells and
//! withdraws (model, provider endpoint) pairs, shows the offers and the status, and sets the
//! seller's Sandbox service configuration (GOSH Sandbox §1) and shows its rentals.
//!
//! The measured seller program stays the authority for qualification, funding, publication,
//! deals and rentals; this facade only submits the owner's inputs and reads what the miner and
//! the chain report. It keeps one complete current `config` (P2): the collateral refresh of the
//! client merges into it and never restores an older `models` value.

mod replacement;

use crate::{
    operator::{attested, secret_request},
    read_chain, run_observed, CollateralInput, Failure, Miner, OperatorApi, Seller, Vendor,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use http::Method;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tee_miner_provider_api::seller_config;
use tee_miner_verifier::{verify_attestation, Collateral, EvidenceEnvelope, VerificationContext};
use tee_seller::{sandbox, Chain, Event, SendError};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub use crate::mining::{Levels, Migration, Mining, MiningProposal, MiningProvider};
use sandbox_records::Record as _;
pub use sandbox_records::{NetworkRelease, Profile, SandboxConfigure, Terms};
pub use tee_miner_verifier::VerificationPolicy;

/// T §9.2: the domain of the owner binding digest.
const BINDING: &[u8] = b"tee-miner/v1/owner-binding\0";

/// Takes the owner binding proof of a miner.
pub type OnBound = Box<dyn Fn(&Value) + Send + Sync>;

/// The inputs of `SellerClient::connect`.
pub struct Config {
    /// The seller's client inputs (P2). `seller.models` is the owner's last complete `models`
    /// value, `{}` for a new or a Sandbox-only seller.
    pub seller: Seller,
    /// T §9.2: the network of the owner binding, from the caller's trusted policy.
    pub network: [u8; 32],
    /// T §9.2, §9.4: the owner key of the binding, which signs every operator request.
    pub owner: SigningKey,
    /// T §7.3, §14 step 3: the trusted verification policy of the release.
    pub policy: VerificationPolicy,
    /// Interfaces §3: the approved NetworkRelease that names the seller's Sandbox service;
    /// `None` without Sandbox selling.
    pub sandbox: Option<NetworkRelease>,
    /// T §14 step 3: to restore a bound miner, the exact owner binding proof of the miner the
    /// owner bound (`Status::binding`), which also names its expected sign key; `None` to bind
    /// a fresh miner.
    pub restore: Option<Value>,
    /// T §14 step 4: receives the checked proof of a fresh miner's binding as soon as the miner
    /// gives it, so that the owner keeps it even when `connect` then fails or is dropped.
    pub on_bound: Option<OnBound>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// An input the canon or the miner refuses (`400 malformed`, `400 bad_secret`).
    Invalid(String),
    /// Not the expected attested instance bound to this owner and wallet; nothing secret was
    /// sent to it.
    Identity(String),
    /// The operator API, the chain or the route is unreachable, not ready or not supported.
    Unavailable(String),
    /// A definitive refusal: of the operator API, of the node or a native status.
    Refused(String),
    /// An earlier submission is still unresolved. A dependent change needs its native or
    /// operator outcome before sending again.
    Unresolved(String),
}

/// One pair to sell (P2): its prices per million tokens and its requested concurrent sale cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SellOptions {
    pub model: String,
    /// The canonical provider endpoint (T §4).
    pub endpoint: String,
    /// Input, cached input and output prices in SHELL base units per million tokens.
    pub prices: [u64; 3],
    /// P2 `deals`: the total requested concurrent sale slots of the pair, not an increment.
    pub slots: u32,
    /// P2: an offered context bound; `None` takes the provider's actual limit.
    pub context_length: Option<u32>,
}

/// T §9.1 `sale_capacity` of one pair, as the measured seller reports it; a count the seller
/// reports as unavailable is `None`, never zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    pub requested: Option<u32>,
    pub reserved: Option<u32>,
    /// Currently proved orderable funded slots.
    pub offered: Option<u32>,
    pub active: Option<u32>,
}

/// The observed state of a pair after a sale or withdrawal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sale {
    /// The accepted `seller/config` sequence that carries the change; `None` while the first
    /// collateral input is still pending, so nothing was submitted yet.
    pub accepted: Option<u64>,
    /// The `config_seq` the measured seller applied; `None` when unknown.
    pub applied: Option<u64>,
    /// The pair's allocation at `applied`; `None` when the seller reports none.
    pub allocation: Option<Allocation>,
}

/// A discovered (model, endpoint) pair (T §9.1 `profiles`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelInfo {
    pub model: String,
    pub endpoint: String,
    /// The actual provider context limit; `None` when unknown.
    pub context_length: Option<u32>,
    /// The endpoint has a session.
    pub ready: bool,
    /// The latest channel probe group of the model passed (T §10.9); `None` before one.
    pub qualified: Option<bool>,
    /// The endpoint's qualified concurrent request limit.
    pub slots: Option<u64>,
}

/// A funded offer of this seller, as the measured seller reports its orderable slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferInfo {
    pub model: String,
    pub endpoint: String,
    pub prices: [u64; 3],
    pub context_length: Option<u32>,
    pub slots: u32,
    /// The authenticated Book offer's expiry in chain seconds.
    pub expires_at: Option<u64>,
}

/// A verified funded Sandbox order and its observed native lifecycle (GOSH Sandbox §§2, 5).
/// Missing event fields and local provisioning or cleanup progress are unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rental {
    pub order: [u8; 64],
    pub terms_sha256: [u8; 32],
    /// The immutable terms (including the resource profile) from the proven deploy input.
    pub terms: Option<Terms>,
    /// The authorized module order's digest, when its native authorization was observed.
    pub order_sha256: Option<[u8; 32]>,
    /// Native delivery, including the delivered flag of a close if the interval is unavailable.
    pub delivered: Option<bool>,
    pub starts_at: Option<u64>,
    pub ends_at: Option<u64>,
    pub rent: u128,
    /// The committed close time and allocated customer refund, when observed.
    pub closed: Option<(u64, u128)>,
    /// The amount in the observed native refund intent.
    pub refund_sent: Option<u128>,
}

/// A Book's finalized report of one native request settlement (M S9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestClosure {
    pub book: [u8; 64],
    pub stream: [u8; 64],
    pub n: u64,
    pub status: u64,
    /// SHELL paid to the seller.
    pub amount: u128,
    /// SHELL the Stream attached to the Book report. Older reports omit this field.
    pub commission: Option<u128>,
    /// Input, cached input and output tokens as reported by the Book.
    pub tokens: [u64; 3],
}

/// T §9.1 `sale_capacity`: the applied `config_seq` and the allocation of each
/// (model, endpoint).
pub type SaleCapacity = (u64, BTreeMap<(String, String), Allocation>);

/// One combined observation; unknown parts are `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// T §9.1: only an explicit true confirms that the miner seals its state.
    pub sealed: bool,
    pub owner_bound: bool,
    /// T §9.2, §14: the miner's stored owner binding proof; the owner keeps it to restore this
    /// exact instance (`Config::restore`).
    pub binding: Option<Value>,
    /// M W3, P5: the `expires_at` of the newest `tee.registration` of this miner in the seller
    /// wallet that the client's view read; `None` when none was read.
    pub registration: Option<u64>,
    pub wallet: [u8; 64],
    /// Native SHELL observed by the authenticated account reader, including an observed zero.
    /// None means absent or unreadable with this adapter.
    pub wallet_balance: Option<u128>,
    /// Authenticated Book closure reports observed for this wallet. The reader can only report
    /// Books it follows. An empty list means no report was observed.
    pub request_closures: Vec<RequestClosure>,
    pub last_seq: Option<u64>,
    /// T §9.1 `tool_data`: the accepted `seller/config` sequence.
    pub config_seq: Option<u64>,
    /// The miner's qualified global concurrent request limit and its busy slots.
    pub slots: Option<(u64, u64)>,
    /// The applied `config_seq` and the allocation of each (model, endpoint).
    pub sale: Option<SaleCapacity>,
    /// T section 9.1: configured models with no current offer.
    pub sale_blocked: BTreeMap<String, String>,
    /// T §9.1, M P8: the slots of the one shared qualified limit that no pair has reserved:
    /// `slots.max` less every pair's distinct reservations; `None` while either is unknown.
    /// A snapshot, not a reservation; provider limits are each endpoint's `ModelInfo::slots`.
    pub available: Option<u64>,
    /// The newest committed configuration of the seller's Sandbox service; the committed
    /// values, not a claim that a hosting route of the seller program can provision.
    pub sandbox: Option<SandboxConfigure>,
    /// The original Sandbox configure nonce whose outcome remains unknown to this client.
    pub sandbox_pending_nonce: Option<u64>,
    /// The current release exposes no authenticated hosting, applied-config or occupancy read.
    pub sandbox_hosting_ready: Option<bool>,
    /// Verified orders observed by the adapter. An empty list means no order was observed.
    pub rentals: Vec<Rental>,
    /// Why the client's background collateral duty and event view stopped; `None` while they run.
    pub stopped: Option<String>,
}

/// The connected client of one Miner and its bound seller wallet.
pub struct SellerClient {
    pub(crate) chain: Arc<dyn Chain>,
    pub(crate) admin: Arc<Admin>,
    pub(crate) seller: Arc<Seller>,
    sandbox: Option<NetworkRelease>,
    /// The public key of the seller wallet key, the owner of its Sandbox service (§4).
    pub(crate) wallet_pubkey: [u8; 32],
    view: Arc<Mutex<View>>,
    pub(crate) changed: tokio::sync::watch::Receiver<u64>,
    pub(crate) wallet_nonce: Arc<crate::WalletNonce>,
    /// One Sandbox configuration or mining call under reconciliation at a time.
    pub(crate) sends: tokio::sync::Mutex<()>,
    pub(crate) task: JoinHandle<()>,
}

impl Drop for SellerClient {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The client's event view: chain time and the authenticated business events this facade reads.
#[derive(Default)]
pub(crate) struct View {
    pub(crate) block_ms: u64,
    /// The error that ended the client's collateral duty.
    stopped: Option<String>,
    events: Vec<Event>,
    /// Wallet sends to this Service whose individual outcome is still unobserved.
    sandbox_sends: BTreeMap<u64, Option<SandboxConfigure>>,
    sandbox_submission: Option<SandboxSubmission>,
    rentals: BTreeMap<[u8; 64], Rental>,
    request_closures: BTreeMap<([u8; 64], u64), RequestClosure>,
    offers: BTreeMap<([u8; 64], [u8; 32]), Event>,
    seen: BTreeSet<Vec<u8>>,
    pub(crate) mining: Option<crate::mining::MiningSend>,
}

struct SandboxSubmission {
    nonce: u64,
    config: SandboxConfigure,
    queued: Option<(String, String)>,
    ambiguous: bool,
    outcome: Option<Result<SandboxConfigure, String>>,
}

impl View {
    /// The chain time and the rows this facade reads.
    fn observe(
        &mut self,
        events: &[Event],
        block_ms: u64,
        wallet: &[u8; 64],
        service: Option<&[u8; 64]>,
    ) {
        self.block_ms = self.block_ms.max(block_ms);
        let service_address = service.map(hex::encode);
        if let Some(address) = &service_address {
            // Account query ordering does not establish cause. Make the proved Wallet sends
            // of this read available before evaluating a Service's exact native handler.
            for event in events
                .iter()
                .filter(|event| event.source == *wallet && event.name == "tee.wallet.sent")
            {
                if !self.seen.contains(&event.id) {
                    self.observe_sandbox_submission(event, wallet, service, address);
                }
            }
        }
        for event in events {
            if !self.seen.insert(event.id.clone()) {
                continue;
            }
            if let Some(send) = self.mining.as_mut().filter(|_| event.source == *wallet) {
                send.observe(event);
            }
            if let Some(address) = &service_address {
                if event.source != *wallet || event.name != "tee.wallet.sent" {
                    self.observe_sandbox_submission(event, wallet, service, address);
                }
            }
            match event.name.as_str() {
                "tee.registration" if event.source == *wallet => self.events.push(event.clone()),
                sandbox::CONFIGURED if Some(&event.source) == service => {
                    self.events.push(event.clone())
                }
                "tee.request.closed" if event.data["seller_wallet"] == hex::encode(wallet) => {
                    if let Some(closed) = request_closure(event) {
                        self.request_closures
                            .insert((closed.stream, closed.n), closed);
                    }
                }
                "tee.offer.stored" | "tee.offer.deleted"
                    if event.data["seller_wallet"] == hex::encode(wallet) =>
                {
                    if let Some(provider) = hex32(&event.data["provider"]) {
                        self.offers.insert((event.source, provider), event.clone());
                    }
                }
                _ => self.observe_rental(event, wallet),
            }
        }
    }

    fn observe_rental(&mut self, event: &Event, wallet: &[u8; 64]) {
        let data = &event.data;
        if event.name == sandbox::ORDER_CREATED && data["seller_wallet"] == hex::encode(wallet) {
            if let (Some(terms_sha256), Some(rent)) =
                (hex32(&data["terms_sha256"]), amount(data, "rent"))
            {
                let terms = data["terms"]
                    .as_str()
                    .and_then(|terms| Terms::from_canonical(&hex::decode(terms).ok()?).ok())
                    .filter(|terms| &terms.seller_wallet == wallet);
                self.rentals.entry(event.source).or_insert(Rental {
                    order: event.source,
                    terms_sha256,
                    terms,
                    order_sha256: None,
                    delivered: None,
                    starts_at: None,
                    ends_at: None,
                    rent,
                    closed: None,
                    refund_sent: None,
                });
            }
        }
        let Some(rental) = self.rentals.get_mut(&event.source) else {
            return;
        };
        match event.name.as_str() {
            "tee.sandbox.order_authorized" => rental.order_sha256 = hex32(&data["order_sha256"]),
            sandbox::LEASE_DELIVERED
                if data["seller_wallet"] == hex::encode(wallet)
                    && amount(data, "rent") == Some(rental.rent) =>
            {
                if let Some((start, end)) = data["starts_at"].as_u64().zip(data["ends_at"].as_u64())
                {
                    rental.delivered = Some(true);
                    rental.starts_at = Some(start);
                    rental.ends_at = Some(end);
                }
            }
            sandbox::LEASE_CLOSED => {
                if let Some(delivered) = data["delivered"].as_u64().filter(|v| *v <= 1) {
                    rental.delivered = Some(delivered == 1);
                }
                rental.closed = data["closed_at"].as_u64().zip(amount(data, "refund"));
            }
            "tee.sandbox.refund_sent" => rental.refund_sent = amount(data, "amount"),
            _ => {}
        }
    }

    fn offer_terms(
        &self,
        book: [u8; 64],
        endpoint: &str,
        miner: &[u8; 32],
        prices: [u64; 3],
        context_length: Option<u32>,
    ) -> Option<(u32, u64)> {
        let event = self
            .offers
            .get(&(book, Sha256::digest(endpoint.as_bytes()).into()))?;
        let data = &event.data;
        let price_bytes: Vec<_> = prices.into_iter().flat_map(u64::to_be_bytes).collect();
        let actual_context = u32::try_from(data["context_length"].as_u64()?).ok()?;
        let expires_at = data["expires_at"].as_u64()?;
        if event.name != "tee.offer.stored"
            || data["miner_pubkey"] != hex::encode(miner)
            || data["prices"] != hex::encode(price_bytes)
            || actual_context == 0
            || context_length.is_some_and(|length| length != actual_context)
            || expires_at <= self.block_ms / 1000
        {
            return None;
        }
        Some((actual_context, expires_at))
    }

    fn observe_sandbox_submission(
        &mut self,
        event: &Event,
        wallet: &[u8; 64],
        service: Option<&[u8; 64]>,
        address: &str,
    ) {
        let data = &event.data;
        if event.source == *wallet && data["to"] == address {
            let Some(nonce) = data["nonce"].as_u64() else {
                return;
            };
            match event.name.as_str() {
                "tee.wallet.sent" if data["sandbox_configure"].as_bool() != Some(false) => {
                    let config = data["sandbox_config"].as_str().and_then(|bytes| {
                        SandboxConfigure::from_canonical(&hex::decode(bytes).ok()?).ok()
                    });
                    self.sandbox_sends.insert(nonce, config);
                }
                "tee.call.failed" => {
                    let Some(status) = data["status"].as_u64() else {
                        return;
                    };
                    self.sandbox_sends.remove(&nonce);
                    if let Some(submission) = self
                        .sandbox_submission
                        .as_mut()
                        .filter(|s| s.nonce == nonce)
                    {
                        submission.outcome =
                            Some(Err(format!("Sandbox nonce {nonce}: status {status}")));
                    }
                }
                _ => {}
            }
        } else if Some(&event.source) == service && event.name == sandbox::CONFIGURED {
            let Some(config) = configured(data) else {
                return;
            };
            let Some(nonce) = data["sandbox_nonce"].as_u64() else {
                // A configuration is an observed state, not evidence of which send caused it.
                if let Some(submission) = self.sandbox_submission.as_mut().filter(|s| {
                    s.outcome.is_none()
                        && s.config == config
                        && self.sandbox_sends.contains_key(&s.nonce)
                }) {
                    submission.ambiguous = true;
                }
                return;
            };
            if self.sandbox_sends.get(&nonce) != Some(&Some(config)) {
                return;
            }
            if let Some(submission) = self
                .sandbox_submission
                .as_mut()
                .filter(|s| s.nonce == nonce)
            {
                if submission.outcome.is_none() && submission.config == config {
                    submission.outcome = Some(Ok(config));
                    // W1: the wallet's earlier sends reached the service before this one.
                    self.sandbox_sends.retain(|sent, _| *sent > nonce);
                }
            } else {
                self.sandbox_sends.remove(&nonce);
            }
        }
    }
}

/// The operator requests of one client: the shared monotonic secret sequence (T §9.4) and the
/// complete current `config` (P2).
pub(crate) struct Admin {
    replaced: std::sync::atomic::AtomicBool,
    api: Arc<dyn OperatorApi>,
    tls: Option<[u8; 32]>,
    ip: IpAddr,
    owner: SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    state: tokio::sync::Mutex<AdminState>,
}

struct AdminState {
    /// The last accepted or still unresolved sequence.
    seq: u64,
    /// The last accepted complete `config`; before the first collateral input only `models`.
    config: Map<String, Value>,
    /// A `config` request without an answer: its sequence and its complete value.
    unresolved: Option<(u64, Map<String, Value>)>,
}

pub(crate) fn hex32(value: &Value) -> Option<[u8; 32]> {
    hex::decode(value.as_str()?).ok()?.try_into().ok()
}

fn json_of(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_default()
}

/// The error of an operator API answer other than `200` (T §9).
fn refused(status: u16, body: &[u8]) -> Error {
    let code = json_of(body)["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let text = format!("{status} {code}");
    match status {
        400 => Error::Invalid(text),
        500..=599 => Error::Unavailable(text),
        _ => Error::Refused(text),
    }
}

fn transport(error: String) -> Error {
    if error == crate::operator::REPLACED {
        Error::Identity(error)
    } else {
        Error::Unavailable(error)
    }
}

impl Admin {
    async fn answer(
        &self,
        ip: IpAddr,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<crate::Answer, String> {
        let result = self.api.request(ip, method, path, body).await;
        if let Some(pin) = self.tls {
            let replaced = match &result {
                Err(reason) => reason == crate::operator::REPLACED,
                Ok(answer) => answer.spki_sha256.is_some_and(|key| key != pin),
            };
            if replaced {
                self.replaced
                    .store(true, std::sync::atomic::Ordering::Release);
                return Err(crate::operator::REPLACED.into());
            }
            if result
                .as_ref()
                .is_ok_and(|answer| answer.spki_sha256.is_none())
            {
                return Err("missing TLS peer key".into());
            }
        }
        result
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, Error> {
        let answer = self.answer(self.ip, method, path, body).await;
        let answer = answer.map_err(transport)?;
        if answer.status != 200 {
            return Err(refused(answer.status, &answer.body));
        }
        Ok(json_of(&answer.body))
    }

    async fn status(&self) -> Result<Value, Error> {
        self.request(Method::GET, "/v1/status", None).await
    }

    /// T §9.4: one secret request under the next sequence. Keep it reserved until the miner
    /// answers. A definitive refusal leaves the accepted sequence unchanged.
    async fn secret(
        &self,
        state: &mut AdminState,
        kind: &str,
        target: &str,
        plaintext: &[u8],
    ) -> Result<Value, Error> {
        // T §9: `seq` is a JSON integer, at most 2^53 - 1.
        let previous = state.seq;
        let seq = previous
            .checked_add(1)
            .filter(|seq| *seq < 1 << 53)
            .ok_or(Error::Unavailable("no next secret sequence".into()))?;
        let request = secret_request(
            &self.owner,
            self.sign,
            self.kem,
            kind,
            target,
            seq,
            plaintext,
        )
        .map_err(Error::Invalid)?;
        state.seq = seq;
        let answer = self
            .answer(self.ip, Method::POST, "/v1/secrets", Some(&request))
            .await
            .map_err(|error| {
                if error == crate::operator::REPLACED {
                    Error::Identity(error)
                } else {
                    Error::Unresolved(format!("{kind} {target} seq {seq}: {error}"))
                }
            })?;
        if answer.status != 200 {
            let body = json_of(&answer.body);
            match body["error"]["code"].as_str() {
                // This reply establishes that the miner's last sequence is at least `seq`.
                Some("stale_seq") => {}
                Some(_) => state.seq = previous,
                None => return Err(Error::Unresolved(format!("{kind} {target} seq {seq}"))),
            }
            return Err(refused(answer.status, &answer.body));
        }
        Ok(json_of(&answer.body))
    }

    /// T §9.4, P2: the complete `config` as the next accepted value, after `reconcile`. A
    /// definitive refusal keeps the previous one; an unanswered one stays unresolved.
    async fn submit(
        &self,
        state: &mut AdminState,
        config: Map<String, Value>,
    ) -> Result<u64, Error> {
        let bytes = serde_json::to_vec(&config).map_err(|_| Error::Invalid("config".into()))?;
        // Unresolved from before the request: a caller that drops the request leaves it to
        // `reconcile`, never to a later `config` built on the previous value.
        let next = state.seq.wrapping_add(1);
        state.unresolved = Some((next, config.clone()));
        match self
            .secret(state, "tool_data", "seller/config", &bytes)
            .await
        {
            Ok(_) => {
                state.unresolved = None;
                state.config = config;
                Ok(state.seq)
            }
            Err(Error::Unresolved(error)) => Err(Error::Unresolved(error)),
            Err(error) => {
                state.unresolved = None;
                Err(error)
            }
        }
    }

    /// T §9.1, §14: an unanswered `config` is accepted when the miner's accepted sequence is
    /// its own, refused when a later or equal `last_seq` is another's; otherwise it stays
    /// unresolved and no new `config` can overwrite it.
    async fn reconcile(&self, state: &mut AdminState) -> Result<(), Error> {
        let Some((seq, _)) = &state.unresolved else {
            return Ok(());
        };
        let status = self.status().await?;
        let accepted = status["tool_data"]["seller"]["config"].as_u64();
        let last = status["last_seq"].as_u64().unwrap_or(0);
        if accepted == Some(*seq) {
            state.config = state.unresolved.take().expect("unresolved").1;
            return Ok(());
        }
        if last >= *seq {
            state.unresolved = None;
            return Ok(());
        }
        Err(Error::Unresolved(format!("config seq {seq}")))
    }
}

/// The client's collateral duty reaches the miner through the same sequence and `config`.
#[async_trait]
impl Miner for Admin {
    async fn attest(&self, ip: IpAddr, nonce: [u8; 32]) -> Result<Option<Value>, Failure> {
        let body = json!({"nonce":hex::encode(nonce)});
        let answer = self
            .answer(ip, Method::POST, "/v1/attest", Some(&body))
            .await
            .map_err(|error| {
                if error == crate::operator::REPLACED {
                    Failure::Final(error)
                } else {
                    Failure::Transient(error)
                }
            })?;
        attested(
            http::StatusCode::from_u16(answer.status).map_err(|_| "bad status")?,
            &answer.body,
        )
    }

    /// P2: the address and the collateral input of the client merged into the current complete
    /// `config`; its `models` stay the owner's current ones.
    async fn config(&self, _: IpAddr, config: &[u8]) -> Result<(), Failure> {
        let refresh: Map<String, Value> =
            serde_json::from_slice(config).map_err(|_| "config is not a JSON object")?;
        let mut state = self.state.lock().await;
        let failure = |error| match error {
            Error::Unavailable(_) | Error::Unresolved(_) => {
                Failure::Transient(format!("{error:?}"))
            }
            error => Failure::Final(format!("{error:?}")),
        };
        if let Err(error) = self.reconcile(&mut state).await {
            let Some((seq, config)) = state
                .unresolved
                .clone()
                .filter(|(seq, _)| matches!(error, Error::Unresolved(_)) && *seq == state.seq)
            else {
                return Err(failure(error));
            };
            // T §9.4: the miner's status shows that it did not take this request; it takes a
            // sequence once, so the same `config` goes again under the same one.
            state.seq = seq - 1;
            if let Err(error) = self.submit(&mut state, config.clone()).await {
                if matches!(&error, Error::Refused(text) if text == "409 stale_seq") {
                    // The first request arrived after all; the next `reconcile` reads that.
                    state.unresolved = Some((seq, config));
                    return Err(Failure::Transient(format!("{error:?}")));
                }
                return Err(failure(error));
            }
        }
        let mut next = state.config.clone();
        next.remove("collateral");
        next.remove("cache_key");
        for field in ["address", "collateral", "cache_key"] {
            if let Some(value) = refresh.get(field) {
                next.insert(field.to_owned(), value.clone());
            }
        }
        next.entry("models").or_insert_with(|| json!({}));
        // The one that `reconcile` found accepted.
        if next != state.config {
            self.submit(&mut state, next).await.map_err(failure)?;
        }
        Ok(())
    }
}

/// T §9.2: the owner binding digest of a binding object.
fn binding_digest(binding: &Value) -> Option<[u8; 32]> {
    let mut bytes = BINDING.to_vec();
    bytes.push(1);
    for value in [
        &binding["network"],
        &binding["owner_contract"]["dapp_id"],
        &binding["owner_contract"]["account_id"],
        &binding["owner_pubkey"],
        &binding["miner_pubkey"],
        &binding["nonce"],
    ] {
        bytes.extend_from_slice(&hex32(value)?);
    }
    Some(Sha256::digest(bytes).into())
}

/// T §9.2, §14 steps 3-4: the stored proof binds exactly this network, wallet, owner and
/// attested miner key, and both signatures verify strictly.
fn bound(proof: &Value, expected: &Value, miner: [u8; 32]) -> bool {
    let fields = [
        "v",
        "network",
        "owner_contract",
        "owner_pubkey",
        "miner_pubkey",
    ];
    if fields.iter().any(|field| proof[*field] != expected[*field]) {
        return false;
    }
    let Some(digest) = binding_digest(proof) else {
        return false;
    };
    if proof["binding_hash"] != hex::encode(digest) {
        return false;
    }
    let verify = |key: Option<[u8; 32]>, signature: &Value| {
        let signature = hex::decode(signature.as_str().unwrap_or_default()).unwrap_or_default();
        let (Some(key), Ok(signature)) = (key, Signature::from_slice(&signature)) else {
            return false;
        };
        VerifyingKey::from_bytes(&key)
            .is_ok_and(|key| key.verify_strict(&digest, &signature).is_ok())
    };
    verify(hex32(&proof["owner_pubkey"]), &proof["owner_sig"])
        && verify(Some(miner), &proof["miner_sig"])
}

impl SellerClient {
    /// T §§7.3, 9.1-9.4, 14: verifies the actual Miner at the seller's machine address against
    /// the trusted policy and the leaf key of the same connection, binds it to the owner and the
    /// seller wallet or verifies its existing binding, installs the designated wallet when the
    /// miner has none, and starts the client's registration collateral duty (P2).
    pub async fn connect(
        config: Config,
        chain: Arc<dyn Chain>,
        vendor: Arc<dyn Vendor>,
        api: Arc<dyn OperatorApi>,
    ) -> Result<Self, Error> {
        let Config {
            mut seller,
            network,
            owner,
            policy,
            sandbox,
            mut restore,
            on_bound,
        } = config;
        let unavailable = Error::Unavailable;
        // P2: `models` maps each model to its (endpoint, settings) pairs.
        let pairs = seller.models.as_object();
        if !pairs.is_some_and(|models| models.values().all(Value::is_object)) {
            return Err(Error::Invalid("models".into()));
        }
        let wallet = seller.wallet;
        let wallet_pubkey = chain
            .wallet_public_key(&seller.wallet_key)
            .map_err(Error::Invalid)?;
        // K1, W3: the wallet key is the key of the designated seller wallet.
        if chain
            .wallet_address(&wallet_pubkey)
            .is_some_and(|address| address != wallet)
        {
            return Err(Error::Invalid(
                "the wallet key is not the seller wallet's".into(),
            ));
        }
        let service = sandbox
            .as_ref()
            .and_then(|release| sandbox::service_address(release, &wallet_pubkey).ok());
        chain.observe_seller(wallet, &wallet_pubkey, sandbox.as_ref());
        for model in pairs.unwrap().keys() {
            if let Some(book) = chain.book_address(model) {
                chain.follow_book(book);
            }
        }
        // P2: the machine of the owner's order, or the address that the cloud provider's API
        // returns; `now` is the newest block time.
        let mut now = 0;
        // The reads of this connection, which also start the client's view.
        let mut read = View::default();
        let ip = loop {
            if let Some(ip) = seller.address.filter(|_| now > 0) {
                break ip;
            }
            let update = chain.next_events().await.map_err(unavailable)?;
            now = now.max(update.block_time_ms / 1000);
            if let Some(ip) = update.events.iter().find_map(|e| seller.machine(e)) {
                seller.address = Some(ip);
            }
            read.block_ms = read.block_ms.max(update.block_time_ms);
            read.events.extend(update.events);
        };
        let owner_pubkey = owner.verifying_key().to_bytes();
        let mut expected = json!({"v":1,"network":hex::encode(network),
            "owner_contract":{"dapp_id":hex::encode(&wallet[..32]),
                "account_id":hex::encode(&wallet[32..])},
            "owner_pubkey":hex::encode(owner_pubkey)});
        let original = restore.as_ref().and_then(|proof| {
            let miner = hex32(&proof["miner_pubkey"])?;
            expected["miner_pubkey"] = proof["miner_pubkey"].clone();
            bound(proof, &expected, miner).then_some(miner)
        });
        let mut admin = Admin {
            replaced: false.into(),
            tls: None,
            api,
            ip,
            owner,
            sign: [0; 32],
            kem: [0; 32],
            state: tokio::sync::Mutex::new(AdminState {
                seq: 0,
                config: Map::new(),
                unresolved: None,
            }),
        };
        let mut pause = crate::Pause::default();
        let (status, input) = loop {
            // T §9.3, §14 step 3: fresh evidence, retried while the miner is not ready.
            let mut nonce = [0; 32];
            OsRng.fill_bytes(&mut nonce);
            let body = json!({"nonce":hex::encode(nonce)});
            let answer = admin
                .answer(ip, Method::POST, "/v1/attest", Some(&body))
                .await
                .map_err(transport)?;
            let status_code = http::StatusCode::from_u16(answer.status)
                .map_err(|_| Error::Unavailable("bad status".into()))?;
            let Some(evidence) = attested(status_code, &answer.body)
                .map_err(|failure| unavailable(failure.into()))?
            else {
                let update = read_chain(&*chain).await;
                now = now.max(update.block_time_ms / 1000);
                read.block_ms = read.block_ms.max(update.block_time_ms);
                read.events.extend(update.events);
                continue;
            };
            let envelope: EvidenceEnvelope = serde_json::from_value(evidence)
                .map_err(|_| Error::Identity("malformed evidence".into()))?;
            let collateral = match vendor.collateral(&envelope).await {
                Ok(value) => value,
                Err(Failure::Transient(reason)) => {
                    eprintln!("retrying vendor read after a pause: {reason}");
                    pause.next().await;
                    let update = read_chain(&*chain).await;
                    now = now.max(update.block_time_ms / 1000);
                    read.block_ms = read.block_ms.max(update.block_time_ms);
                    read.events.extend(update.events);
                    continue;
                }
                Err(failure) => return Err(unavailable(failure.into())),
            };
            let context = VerificationContext {
                now_seconds: now,
                expected_nonce: nonce,
            };
            let verified = verify_attestation(&envelope, &collateral, &policy, &context)
                .map_err(|error| Error::Identity(format!("{error:?}")))?;
            let manifest: Value = serde_json::from_slice(&envelope.key_manifest)
                .map_err(|_| Error::Identity("malformed manifest".into()))?;
            let spki = hex32(&manifest["tls_spki_sha256"]);
            if manifest["v"] != 2
                || hex32(&manifest["sign"]) != Some(verified.miner_pubkey)
                || spki.is_none()
                || answer.spki_sha256 != spki
            {
                return Err(Error::Identity(
                    "the manifest is not this connection's".into(),
                ));
            }
            if admin.tls.is_none() {
                if let Some(api) = admin
                    .api
                    .pinned(spki.unwrap())
                    .map_err(Error::Unavailable)?
                {
                    admin.api = api;
                }
            }
            admin.tls = spki;
            // A restart has no pinned connection. Compare fresh verified evidence with
            // the owner's signed binding before asking the replacement for its status.
            if let Some(old) = original.filter(|old| *old != verified.miner_pubkey) {
                if read
                    .events
                    .iter()
                    .rev()
                    .find(|e| {
                        e.source == wallet
                            && e.name == "tee.registration"
                            && e.data["miner_pubkey"] == hex::encode(old)
                    })
                    .is_some_and(|e| hex32(&e.data["tls_spki_sha256"]) == spki)
                {
                    return Err(Error::Identity(
                        "different signing key on the same connection".into(),
                    ));
                }
                let nonces = crate::WalletNonce::default();
                nonces.observe(&read.events, &wallet);
                let mut view = View::default();
                view.observe(&read.events, read.block_ms, &wallet, None);
                if view.offers.is_empty() {
                    println!("offers withdrawn: 0, refused: 0");
                } else {
                    replacement::withdraw(&*chain, &seller, old, view, &nonces, &seller.models)
                        .await;
                }
                return Err(Error::Identity(crate::operator::REPLACED.into()));
            }
            admin.sign = verified.miner_pubkey;
            admin.kem = hex32(&manifest["kem"]).ok_or(Error::Identity("no kem".into()))?;
            let status = admin.status().await?;
            expected["miner_pubkey"] = json!(hex::encode(verified.miner_pubkey));
            // W3, T §10.5: a seller wallet key the measured seller published is the designated
            // one.
            let published = &manifest["tools"]["seller"]["wallet_ed25519"];
            if !published.is_null() && *published != json!(hex::encode(wallet_pubkey)) {
                return Err(Error::Identity(
                    "the miner holds another seller wallet".into(),
                ));
            }
            match manifest["operator"].as_str() {
                // T §14 step 3: a restore is never treated as a fresh miner.
                None if restore.is_some() => {
                    return Err(Error::Identity("not the bound miner".into()));
                }
                // T §9.2, §14 step 4: the one-time binding, then the bound manifest again.
                None => {
                    let mut binding = expected.clone();
                    binding["nonce"] = status["bootstrap_nonce"].clone();
                    let digest = binding_digest(&binding)
                        .ok_or(Error::Identity("no bootstrap nonce".into()))?;
                    let signature = ed25519_dalek::Signer::sign(&admin.owner, &digest);
                    binding["owner_sig"] = json!(hex::encode(signature.to_bytes()));
                    let proof = admin
                        .request(Method::PUT, "/v1/operator", Some(&binding))
                        .await?;
                    if !bound(&proof["owner_binding"], &expected, verified.miner_pubkey) {
                        return Err(Error::Identity("the binding proof differs".into()));
                    }
                    if let Some(on_bound) = &on_bound {
                        on_bound(&proof["owner_binding"]);
                    }
                    // The bound manifest is checked next against the proof just obtained.
                    restore = Some(proof["owner_binding"].clone());
                }
                Some(operator) if operator == hex::encode(owner_pubkey) => {
                    // T §14 step 3: the expected sign key and the exact original binding.
                    if restore.as_ref() != Some(&status["owner_binding"])
                        || !bound(&status["owner_binding"], &expected, verified.miner_pubkey)
                    {
                        return Err(Error::Identity("the stored binding differs".into()));
                    }
                    // P2: an SNP report and its original collateral fit the V5 call, so no cache
                    // entry is paid for; those of the other platforms go through one.
                    let input = match collateral {
                        Collateral::Snp(_) => CollateralInput::Raw,
                        _ => CollateralInput::Cache,
                    };
                    break (status, input);
                }
                Some(_) => return Err(Error::Identity("another owner bound the miner".into())),
            }
        };
        // T §9.4, §14: the next sequences follow the miner's `last_seq`.
        {
            let mut state = admin.state.lock().await;
            state.seq = status["last_seq"].as_u64().unwrap_or(0);
            let models = std::mem::take(&mut seller.models);
            state.config.insert("models".into(), models);
            if status["tool_data"]["seller"]["wallet"].is_null() {
                let key = seller.wallet_key.clone();
                admin
                    .secret(&mut state, "tool_data", "seller/wallet", &key)
                    .await?;
            }
        }
        let admin = Arc::new(admin);
        let seller = Arc::new(seller);
        let wallet_nonce = Arc::new(crate::WalletNonce::default());
        wallet_nonce.observe(&read.events, &wallet);
        let mut view = View::default();
        view.observe(&read.events, read.block_ms, &wallet, service.as_ref());
        let view = Arc::new(Mutex::new(view));
        let (notify, changed) = tokio::sync::watch::channel(0u64);
        let task = {
            let (chain, admin, seller, view) =
                (chain.clone(), admin.clone(), seller.clone(), view.clone());
            let wallet_nonce = wallet_nonce.clone();
            tokio::spawn(async move {
                let observed = view.clone();
                let observe = move |events: &[Event], block_ms: u64| {
                    let mut view = observed.lock().unwrap();
                    view.observe(events, block_ms, &wallet, service.as_ref());
                    drop(view);
                    notify.send_modify(|n| *n += 1);
                };
                let Err(error) = run_observed(
                    &*chain,
                    &*admin,
                    &*vendor,
                    &seller,
                    input,
                    &wallet_nonce,
                    &observe,
                )
                .await;
                view.lock().unwrap().stopped = Some(error);
            })
        };
        Ok(Self {
            chain,
            admin,
            seller,
            sandbox,
            wallet_pubkey,
            view,
            changed,
            wallet_nonce,
            sends: tokio::sync::Mutex::new(()),
            task,
        })
    }

    /// T §9.4: activates or replaces the provider grant of the canonical `endpoint` with the
    /// user's own `api_key`, or revokes it with `None`; then the endpoint's discovered models.
    pub async fn set_provider(
        &self,
        endpoint: &str,
        api_key: Option<Zeroizing<String>>,
    ) -> Result<Vec<ModelInfo>, Error> {
        let api_key = api_key.as_ref().map(|key| key.as_str());
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&json!({"base_url":endpoint,"api_key":api_key}))
                .map_err(|_| Error::Invalid("credential".into()))?,
        );
        {
            let mut state = self.admin.state.lock().await;
            self.admin
                .secret(&mut state, "provider_credential", endpoint, &plaintext)
                .await?;
        }
        let models = self.models().await?;
        Ok(models
            .into_iter()
            .filter(|m| m.endpoint == endpoint)
            .collect())
    }

    pub(crate) fn view(&self) -> std::sync::MutexGuard<'_, View> {
        self.view.lock().unwrap()
    }

    /// P2: the endpoints of the current `models`.
    pub(crate) async fn sold_endpoints(&self) -> BTreeSet<String> {
        let state = self.admin.state.lock().await;
        let models = state.config.get("models").and_then(Value::as_object);
        let pairs = models.into_iter().flat_map(|models| models.values());
        pairs
            .filter_map(Value::as_object)
            .flat_map(|pairs| pairs.keys().cloned())
            .collect()
    }

    /// T §9.1: the discovered (model, endpoint) pairs, their context limits and qualification.
    pub async fn models(&self) -> Result<Vec<ModelInfo>, Error> {
        let status = self.admin.status().await?;
        let mut models = Vec::new();
        for (endpoint, profile) in status["profiles"].as_object().into_iter().flatten() {
            for model in profile["models"].as_array().into_iter().flatten() {
                let Some(model) = model.as_str() else {
                    continue;
                };
                let probe = &profile["probe"][model]["ok"];
                models.push(ModelInfo {
                    model: model.to_owned(),
                    endpoint: endpoint.clone(),
                    context_length: profile["context_lengths"][model]
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok()),
                    ready: profile["ready"] == true,
                    qualified: probe.as_bool(),
                    slots: profile["slots"]["max"].as_u64(),
                });
            }
        }
        Ok(models)
    }

    /// P2, P8: sets exactly this pair in the current `config`, all other pairs unchanged. The
    /// measured seller qualifies, funds and publishes at most `slots` of the actual capacity.
    pub async fn sell(&self, sale: SellOptions) -> Result<Sale, Error> {
        let mut pair = json!({"prices":sale.prices,"deals":sale.slots});
        if let Some(length) = sale.context_length {
            pair["context_length"] = json!(length);
        }
        let (model, endpoint) = (sale.model.clone(), sale.endpoint.clone());
        let result = self
            .change(&model, &endpoint, |models| {
                let pairs = models.entry(model.clone()).or_insert_with(|| json!({}));
                pairs[&endpoint] = pair;
            })
            .await?;
        if let Some(book) = self.chain.book_address(&model) {
            self.chain.follow_book(book);
        }
        Ok(result)
    }

    /// P2, P8: removes exactly this pair from the current `config`; the seller withdraws its
    /// offer and keeps the existing deals' obligations.
    pub async fn withdraw(&self, model: &str, endpoint: &str) -> Result<Sale, Error> {
        self.change(model, endpoint, |models| {
            let empty = models
                .get_mut(model)
                .and_then(Value::as_object_mut)
                .map(|pairs| {
                    pairs.remove(endpoint);
                    pairs.is_empty()
                });
            if empty == Some(true) {
                models.remove(model);
            }
        })
        .await
    }

    async fn change(
        &self,
        model: &str,
        endpoint: &str,
        edit: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<Sale, Error> {
        let accepted = {
            let mut state = self.admin.state.lock().await;
            self.admin.reconcile(&mut state).await?;
            let mut next = state.config.clone();
            let mut models = next
                .get("models")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            edit(&mut models);
            next.insert("models".into(), Value::Object(models));
            if next.contains_key("address") {
                Some(self.admin.submit(&mut state, next).await?)
            } else {
                // P2: no collateral input yet; the client's first `config` carries it, so its
                // pairs pass the shared validator now and its collateral duty still runs.
                checked(&next, self.admin.ip)?;
                if self.task.is_finished() {
                    return Err(Error::Unavailable(
                        "the client's collateral duty stopped".into(),
                    ));
                }
                state.config = next;
                None
            }
        };
        let status = self.admin.status().await?;
        let sale = sale_capacity(&status);
        Ok(Sale {
            accepted,
            applied: sale.as_ref().map(|(seq, _)| *seq),
            allocation: sale.and_then(|(_, pairs)| {
                pairs.get(&(model.to_owned(), endpoint.to_owned())).copied()
            }),
        })
    }

    /// The seller's orderable funded slots with matching terms from the authenticated Book.
    pub async fn offers(&self) -> Result<Vec<OfferInfo>, Error> {
        // The local `config` and the status under one lock: no change of this client completes
        // between them, and an unknown outcome has no known prices.
        let state = self.admin.state.lock().await;
        if let Some((seq, _)) = &state.unresolved {
            return Err(Error::Unresolved(format!("config seq {seq}")));
        }
        let status = self.admin.status().await?;
        let config = state.config.clone();
        drop(state);
        let accepted = status["tool_data"]["seller"]["config"].as_u64();
        // T §9.1: an unavailable snapshot is unknown, not an empty offer list.
        let Some((applied, pairs)) = sale_capacity(&status) else {
            return Err(Error::Unavailable("no sale capacity".into()));
        };
        if accepted != Some(applied) {
            return Err(Error::Unavailable(format!(
                "the seller applied config {applied}, not the accepted {accepted:?}"
            )));
        }
        let mut offers = Vec::new();
        let view = self.view.lock().unwrap();
        for ((model, endpoint), allocation) in pairs {
            let offered = allocation.offered.ok_or(Error::Unavailable(format!(
                "offered slots of {model} {endpoint}"
            )))?;
            if offered == 0 {
                continue;
            }
            let unavailable =
                || Error::Unavailable(format!("matching standing offer for {model} {endpoint}"));
            let pair = &config["models"][&model][&endpoint];
            let prices =
                serde_json::from_value(pair["prices"].clone()).map_err(|_| unavailable())?;
            let length = pair["context_length"]
                .as_u64()
                .or_else(|| status["profiles"][&endpoint]["context_lengths"][&model].as_u64());
            let expected_context = length.and_then(|n| u32::try_from(n).ok());
            let book = self.chain.book_address(&model).ok_or_else(&unavailable)?;
            let (context_length, expires_at) = view
                .offer_terms(book, &endpoint, &self.admin.sign, prices, expected_context)
                .ok_or_else(unavailable)?;
            offers.push(OfferInfo {
                context_length: Some(context_length),
                model,
                endpoint,
                prices,
                slots: offered,
                expires_at: Some(expires_at),
            });
        }
        Ok(offers)
    }

    // P2, P19: only a definitive ingress refusal releases a reserved send.
    pub(crate) async fn wait_after_refusal(
        &self,
        changed: &mut tokio::sync::watch::Receiver<u64>,
        block: u64,
        nonce: u64,
        reason: &str,
    ) -> Result<(), Error> {
        if !tee_seller::retry_wallet_refusal(reason) {
            return Err(Error::Refused(reason.into()));
        }
        eprintln!(
            "Wallet refused nonce {nonce} ({reason}), waiting for a newer block before retrying."
        );
        while self.view.lock().unwrap().block_ms <= block {
            if changed.changed().await.is_err() {
                return Err(Error::Unavailable("the event reader stopped".into()));
            }
        }
        Ok(())
    }

    /// Submit the existing Service configuration and wait for its observed effect or refusal.
    /// A service that is not deployed yet is `Unavailable` and nothing is sent.
    /// Dropping the future leaves its nonce under observation in this client. A later call
    /// reports an earlier submission without sending until the wallet's execution of it is
    /// observed; an observed prior refusal is returned with its nonce. Indistinguishable sends
    /// leave the original outcome unresolved. An executed earlier send does not block: the
    /// service gets the wallet's messages in nonce order and each sets the whole configuration.
    /// A new client cannot recover an unobserved enqueue from a dropped client.
    pub async fn configure_sandboxes(
        &self,
        config: SandboxConfigure,
    ) -> Result<SandboxConfigure, Error> {
        let release = self
            .sandbox
            .as_ref()
            .ok_or(Error::Unavailable("no Sandbox release".into()))?;
        let call = sandbox::configure_call(release, &self.wallet_pubkey, &config)
            .map_err(|_| Error::Invalid("configuration".into()))?;
        let _send = self.sends.lock().await;
        // Security Protocol (ServiceInit): the service is deployed before its configuration. An
        // address without code keeps the message's value and answers nothing.
        let deployed = self.chain.initialized(call.to).await;
        if !deployed.map_err(Error::Unavailable)? {
            return Err(Error::Unavailable(
                "the Sandbox service is not deployed".into(),
            ));
        }
        let mut changed = self.changed.clone();
        let prior = self
            .view
            .lock()
            .unwrap()
            .sandbox_submission
            .as_ref()
            .map(|s| s.nonce);
        if let Some(nonce) = prior {
            self.reconcile_sandbox_queue(nonce).await;
        }
        let (nonce, submitted) = loop {
            let sending = self.wallet_nonce.sending.lock().await;
            let (nonce, block) = {
                let mut view = self.view.lock().unwrap();
                if let Some(prior) = &view.sandbox_submission {
                    match &prior.outcome {
                        // P19, W1: a send that the wallet executed precedes the next one.
                        None if !prior.ambiguous
                            && view.sandbox_sends.contains_key(&prior.nonce) =>
                        {
                            view.sandbox_submission = None
                        }
                        None => return Err(sandbox_unresolved(prior.nonce)),
                        Some(Err(text)) => {
                            let error = Error::Refused(text.clone());
                            view.sandbox_submission = None;
                            return Err(error);
                        }
                        Some(Ok(_)) => view.sandbox_submission = None,
                    }
                }
                if self.task.is_finished() {
                    return Err(Error::Unavailable("the event reader stopped".into()));
                }
                // W1: reserve the nonce and the original business input before the first await.
                let nonce = self
                    .wallet_nonce
                    .next(view.block_ms)
                    .ok_or(Error::Unavailable("no next wallet nonce".into()))?;
                view.sandbox_submission = Some(SandboxSubmission {
                    nonce,
                    config,
                    queued: None,
                    ambiguous: false,
                    outcome: None,
                });
                (nonce, view.block_ms)
            };
            let submitted = self
                .chain
                .wallet_send(&self.seller.wallet_key, nonce, call.clone())
                .await;
            drop(sending);
            let Err(SendError::Refused(reason)) = &submitted else {
                break (nonce, submitted);
            };
            self.view.lock().unwrap().sandbox_submission = None;
            self.wait_after_refusal(&mut changed, block, nonce, reason)
                .await?;
        };
        if let Err(SendError::Unknown {
            message_hash: Some(hash),
            node: Some(node),
        }) = submitted
        {
            self.view
                .lock()
                .unwrap()
                .sandbox_submission
                .as_mut()
                .unwrap()
                .queued = Some((node, hash));
        }

        loop {
            self.reconcile_sandbox_queue(nonce).await;
            {
                let mut view = self.view.lock().unwrap();
                let submission = view.sandbox_submission.as_mut().unwrap();
                if let Some(result) = submission.outcome.take() {
                    view.sandbox_submission = None;
                    return result.map_err(Error::Refused);
                }
                if submission.ambiguous || self.task.is_finished() {
                    return Err(sandbox_unresolved(nonce));
                }
            }
            if changed.changed().await.is_err() {
                return Err(sandbox_unresolved(nonce));
            }
        }
    }

    async fn reconcile_sandbox_queue(&self, nonce: u64) {
        let queued = {
            let view = self.view.lock().unwrap();
            view.sandbox_submission
                .as_ref()
                .filter(|s| s.outcome.is_none() && !view.sandbox_sends.contains_key(&nonce))
                .and_then(|s| s.queued.clone())
        };
        let Some((node, hash)) = queued else {
            return;
        };
        if let Some(text) = self.chain.message_status(&node, &hash).await {
            let mut view = self.view.lock().unwrap();
            if !view.sandbox_sends.contains_key(&nonce) {
                let submission = view.sandbox_submission.as_mut().unwrap();
                if submission.outcome.is_none() {
                    submission.outcome = Some(Err(format!("Sandbox nonce {nonce}: {text}")));
                }
            }
        }
    }

    /// The funded orders this adapter verified for the seller, with observed lifecycle events.
    /// A missing order or transition does not establish that it never occurred.
    pub fn sandboxes(&self) -> Vec<Rental> {
        self.view
            .lock()
            .unwrap()
            .rentals
            .values()
            .cloned()
            .collect()
    }

    /// The combined observation of the miner, its seller and the Sandbox service.
    pub async fn status(&self) -> Result<Status, Error> {
        let status = self.admin.status().await?;
        let wallet_balance = self.chain.wallet_balance(self.seller.wallet).await;
        let slots = &status["slots"];
        let sale = sale_capacity(&status);
        let available = slots["max"]
            .as_u64()
            .zip(reserved(&status))
            .map(|(max, reserved)| max.saturating_sub(reserved));
        let binding = Some(status["owner_binding"].clone()).filter(|b| !b.is_null());
        let view = self.view.lock().unwrap();
        let panicked = || {
            self.task
                .is_finished()
                .then(|| "the client panicked".into())
        };
        let stopped = view.stopped.clone().or_else(panicked);
        let sandbox = view
            .events
            .iter()
            .rev()
            .find(|e| e.name == sandbox::CONFIGURED)
            .and_then(|event| configured(&event.data));
        let miner = hex::encode(self.admin.sign);
        let registration = view
            .events
            .iter()
            .rev()
            .find(|e| e.name == "tee.registration" && e.data["miner_pubkey"] == miner)
            .and_then(|e| e.data["expires_at"].as_u64());
        Ok(Status {
            sealed: status["sealed"] == true,
            owner_bound: binding.is_some(),
            binding,
            registration,
            wallet: self.seller.wallet,
            wallet_balance,
            request_closures: view.request_closures.values().cloned().collect(),
            last_seq: status["last_seq"].as_u64(),
            config_seq: status["tool_data"]["seller"]["config"].as_u64(),
            slots: slots["max"].as_u64().zip(slots["busy"].as_u64()),
            sale,
            sale_blocked: status["sale_blocked"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(model, reason)| Some((model.clone(), reason.as_str()?.to_owned())))
                .collect(),
            available,
            sandbox,
            sandbox_pending_nonce: view
                .sandbox_submission
                .as_ref()
                .filter(|submission| submission.outcome.is_none())
                .map(|submission| submission.nonce)
                .or_else(|| view.sandbox_sends.keys().next().copied()),
            sandbox_hosting_ready: None,
            rentals: view.rentals.values().cloned().collect(),
            stopped,
        })
    }
}

fn sandbox_unresolved(nonce: u64) -> Error {
    Error::Unresolved(format!("Sandbox configuration nonce {nonce}"))
}

pub(crate) fn amount(data: &Value, name: &str) -> Option<u128> {
    data[name].as_str()?.parse().ok()
}

fn request_closure(event: &Event) -> Option<RequestClosure> {
    let data = &event.data;
    Some(RequestClosure {
        book: event.source,
        stream: hex::decode(data["stream"].as_str()?)
            .ok()?
            .try_into()
            .ok()?,
        n: data["n"].as_u64()?,
        status: data["status"].as_u64()?,
        amount: amount(data, "amount")?,
        commission: amount(data, "commission"),
        tokens: [
            data["input"].as_u64()?,
            data["cached"].as_u64()?,
            data["output"].as_u64()?,
        ],
    })
}

/// T §9.4, P2: the miner's shared `config` validator on `config` before its first collateral
/// input, completed with this machine's buyer address and a key of the cache key's form.
fn checked(config: &Map<String, Value>, ip: IpAddr) -> Result<(), Error> {
    let mut whole = config.clone();
    let address = std::net::SocketAddr::new(ip, 8701).to_string();
    whole.entry("address").or_insert(json!(address));
    if !whole.contains_key("collateral") {
        whole
            .entry("cache_key")
            .or_insert(json!(hex::encode([0u8; 32])));
    }
    let bytes = serde_json::to_vec(&whole).map_err(|_| Error::Invalid("config".into()))?;
    seller_config::validate(&bytes)
        .map(|_| ())
        .map_err(|_| Error::Invalid("config".into()))
}

/// Interfaces §2: the values of a service's `configured` event.
fn configured(data: &Value) -> Option<SandboxConfigure> {
    let profile = hex::decode(data["profile"].as_str()?).ok()?;
    Some(SandboxConfigure {
        enabled: match data["enabled"].as_u64()? {
            0 => false,
            1 => true,
            _ => return None,
        },
        profile: Profile::from_canonical(&profile).ok()?,
        min_price_per_minute: data["min_price_per_minute"].as_str()?.parse().ok()?,
        slots: data["slots"].as_u64()?,
    })
}

/// T §9.1: the distinct P8 reservations of every pair, `None` when the snapshot or any pair's
/// count is unknown.
fn reserved(status: &Value) -> Option<u64> {
    let models = status["sale_capacity"]["models"].as_object()?;
    let mut total = 0u64;
    for endpoints in models.values() {
        for pair in endpoints.as_object()?.values() {
            total = total.checked_add(pair["reserved"].as_u64()?)?;
        }
    }
    Some(total)
}

/// T §9.1 `sale_capacity`: the applied `config_seq` and each pair's allocation.
fn sale_capacity(status: &Value) -> Option<SaleCapacity> {
    let sale = &status["sale_capacity"];
    let seq = sale["config_seq"].as_u64()?;
    let count = |pair: &Value, name: &str| pair[name].as_u64().and_then(|n| u32::try_from(n).ok());
    let mut pairs = BTreeMap::new();
    for (model, endpoints) in sale["models"].as_object()? {
        for (endpoint, pair) in endpoints.as_object()? {
            let allocation = Allocation {
                requested: count(pair, "requested"),
                reserved: count(pair, "reserved"),
                offered: count(pair, "offered"),
                active: count(pair, "active"),
            };
            pairs.insert((model.clone(), endpoint.clone()), allocation);
        }
    }
    Some((seq, pairs))
}
