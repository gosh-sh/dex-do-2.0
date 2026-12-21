#![doc = include_str!("../README.md")]
//!
//! The seller's client (`TEE_Market.md` §2, P2): the owner's program outside the machine. It reads the
//! `deploy.success` event of the owner's order, or of a VLEK placement has the address that its
//! cloud provider's API returns, and passes the machine's address to the seller's `config`, and it
//! passes there the original collateral of the machine's report or, prepared through the seller
//! wallet, the cache key of its entry. It reads the blockchain through the network node adapter
//! of the seller program (`tee_seller::Chain`, `TEE_Market.md` introduction).

mod operator;
pub mod sdk;
#[cfg(test)]
mod sdk_tests;
#[cfg(test)]
mod tests;
mod vendor;

pub use operator::{config_request, secret_request, Answer, Https, Operator, OperatorApi};
pub use vendor::ChipVendor;

use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use tee_miner_verifier::{Collateral, EvidenceEnvelope};
use tee_seller::{
    method_id, policy_opening::policy_opening, tariff, Chain, ChainUpdate, Event, WalletCall,
};
use tokio::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The port of the `address` of `config`, which buyers reach (P2, T §14 step 1).
const BUYER_PORT: u16 = 8701;
/// The verifier contract's method of V4 (V10).
const PREPARE: &str = "tee.prepare_collateral";
/// P19: `VM_ACCOUNT_FROZEN` requires a funding change and `full` a cache capacity change.
const FROZEN: u64 = 12;
const FULL: u64 = 1004;
/// K4: the successful policy selection of the verifier contract.
const CODE_SELECTED: &str = "tee.code.selected";
/// P2: which collateral input the operator supplies in `config` for V5.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CollateralInput {
    /// The original public collateral itself, when its V5 call fits and is funded.
    Raw,
    /// The key of a cache entry that V4 prepares, for reuse or when the native limits require it.
    Cache,
}

/// P2, P19: a failure of the miner's API or of a chip vendor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// It may pass, so the client asks again: no connection, no answer, or an answer that the
    /// service is busy or failed (HTTP 429 or 5xx).
    Transient(String),
    /// A definitive refusal or a defect, which ends the client with this reason.
    Final(String),
}

impl Failure {
    /// The failure `text` of an HTTP answer with `status`.
    fn of(status: reqwest::StatusCode, text: String) -> Self {
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Self::Transient(text);
        }
        Self::Final(text)
    }
}
impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self::Final(text)
    }
}
impl From<&str> for Failure {
    fn from(text: &str) -> Self {
        Self::Final(text.into())
    }
}
impl From<Failure> for String {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Transient(text) | Failure::Final(text) => text,
        }
    }
}

/// The miner's operator API at the machine's address (T §9).
#[async_trait]
pub trait Miner: Send + Sync {
    /// T §9.3: the evidence for `nonce`, or `None` while the miner answers `503 not_ready`.
    async fn attest(&self, ip: IpAddr, nonce: [u8; 32]) -> Result<Option<Value>, Failure>;
    /// T §9.4: `config` as the seller's tool data `seller/config`.
    async fn config(&self, ip: IpAddr, config: &[u8]) -> Result<(), Failure>;
}

/// P2: the collateral of the report in `evidence` from its chip vendor, in the form of V10.
#[async_trait]
pub trait Vendor: Send + Sync {
    async fn collateral(&self, evidence: &EvidenceEnvelope) -> Result<Collateral, Failure>;
}

/// The inputs of the client.
pub struct Seller {
    /// The seller wallet, and its key in the network's standard wallet format, which signs the
    /// wallet's `send` (W1).
    pub wallet: [u8; 64],
    pub wallet_key: Zeroizing<Vec<u8>>,
    /// The verifier contract of the machine's platform (V4).
    pub verifier: [u8; 64],
    /// The contract with the deployer and miner code, whose `tee.release.retiring` records a
    /// release's retirement cutoff (K3, V6).
    pub releases: [u8; 64],
    /// The Nitro verifier contract, and the module operator and the number of the owner's order
    /// (V10, R2).
    pub nitro: [u8; 64],
    pub operator: [u8; 32],
    pub order: u64,
    /// P2: the `models` of `config`, which the seller sets.
    pub models: Value,
    /// P2: the machine's address that the API of the cloud provider returns for a VLEK placement
    /// (O §6.6), which has no deployment module and no `deploy.success`; else `None`.
    pub address: Option<IpAddr>,
    /// K4, T §15: the exact public executable of the verifier from the approved release, the
    /// `verifier.wasm` that the seller program also opens; without it no selection has its opening.
    pub verifier_wasm: Option<Vec<u8>>,
}

impl Seller {
    /// K4: the `effective_at` of the `tee.policy.v1` record of the selection `data`, opened from
    /// the approved executable whose BLAKE3 is the selection's `code_hash`; `None` without it.
    fn effective_at(&self, data: &Value) -> Option<u64> {
        let code_hash: [u8; 32] = hex::decode(data["code_hash"].as_str()?)
            .ok()?
            .try_into()
            .ok()?;
        let opening = policy_opening(self.verifier_wasm.as_deref()?, &code_hash)?;
        Some(opening.effective_at)
    }

    /// V10: an event `name` of the Nitro verifier contract about the owner's order.
    fn of_order(&self, event: &Event, name: &str) -> bool {
        let data = &event.data;
        event.source == self.nitro
            && event.name == name
            && data["order"].as_u64() == Some(self.order)
            && data["wallet"] == hex::encode(self.wallet)
            && data["operator"] == hex::encode(self.operator)
    }

    /// V10: the machine's address in the `deploy.success` of the owner's order, an IPv4 or IPv6
    /// literal in ASCII.
    fn machine(&self, event: &Event) -> Option<IpAddr> {
        if !self.of_order(event, "deploy.success") {
            return None;
        }
        let address = hex::decode(event.data["address"].as_str()?).ok()?;
        String::from_utf8(address).ok()?.parse().ok()
    }

    /// W6, T §16: the log line of an attempt summary `deploy.result` of the owner's order, with its
    /// statuses and its error code, the zero-padded ASCII `code` of V10.
    fn summary(&self, event: &Event) -> Option<String> {
        if !self.of_order(event, "deploy.result") {
            return None;
        }
        let data = &event.data;
        let code = hex::decode(data["code"].as_str()?).ok()?;
        let code = String::from_utf8_lossy(code.split(|&byte| byte == 0).next()?);
        let (attempt, kind, step) = (&data["attempt"], &data["kind"], &data["step"]);
        let code = code.escape_default();
        Some(format!(
            "deploy.result order={} attempt={attempt} kind={kind} step={step} code={code}",
            self.order
        ))
    }
}

/// The client of the vendors and of the operator API: HTTPS only, without redirects or a proxy.
fn https_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
}

/// Runs the client with a cache entry (`CollateralInput::Cache`), see `run_with`.
pub async fn run(
    chain: &dyn Chain,
    miner: &dyn Miner,
    vendor: &dyn Vendor,
    seller: &Seller,
) -> Result<Infallible, String> {
    run_with(chain, miner, vendor, seller, CollateralInput::Cache).await
}

/// Runs the client until a definitive failure (`Failure::Final`) or the last wallet nonce, and gives
/// that error; `input` is the collateral input that `config` carries (P2).
pub async fn run_with(
    chain: &dyn Chain,
    miner: &dyn Miner,
    vendor: &dyn Vendor,
    seller: &Seller,
    input: CollateralInput,
) -> Result<Infallible, String> {
    let wallet = WalletNonce::default();
    run_observed(chain, miner, vendor, seller, input, &wallet, &|_, _| {}).await
}

/// W1: local submissions of this wallet share the observed nonce and enter the transport in order.
#[derive(Default)]
pub(crate) struct WalletNonce {
    last: AtomicU64,
    pub(crate) sending: tokio::sync::Mutex<()>,
}

impl WalletNonce {
    fn observe(&self, events: &[Event], wallet: &[u8; 64]) {
        for event in events {
            if event.source == *wallet && event.name == "tee.wallet.sent" {
                if let Some(nonce) = event.data["nonce"].as_u64() {
                    self.last.fetch_max(nonce, Ordering::Relaxed);
                }
            }
        }
    }

    fn next(&self, clock_ms: u64) -> Option<u64> {
        let next = |nonce: u64| nonce.checked_add(1).map(|next| next.max(clock_ms));
        self.last
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, next)
            .ok()
            .and_then(next)
    }
}

/// `run_with` that passes the new events of each chain read and that read's block time in
/// milliseconds to `observe`, the only reader of its event view.
pub(crate) async fn run_observed(
    chain: &dyn Chain,
    miner: &dyn Miner,
    vendor: &dyn Vendor,
    seller: &Seller,
    input: CollateralInput,
    wallet: &WalletNonce,
    observe: &(dyn Fn(&[Event], u64) + Send + Sync),
) -> Result<Infallible, String> {
    let mut client = Client {
        chain,
        miner,
        vendor,
        seller,
        observe,
        seen: HashSet::new(),
        pending: VecDeque::new(),
        cache_expiries: BTreeSet::new(),
        block_ms: 0,
        clock: None,
        wallet,
    };
    // P2: the machine of the owner's order, or the address that the cloud provider's API returns.
    let ip = match seller.address {
        Some(ip) => ip,
        None => loop {
            if let Some(ip) = seller.machine(&client.next().await) {
                break ip;
            }
        },
    };
    if input == CollateralInput::Raw {
        // P2: the original collateral, refreshed after each registration and policy selection.
        let mut supplied = client.collateral(ip).await?;
        client.config(ip, json!({"collateral":supplied})).await?;
        loop {
            let event = client.next().await;
            let registration = event.source == seller.wallet && event.name == "tee.registration";
            let policy = event.source == seller.verifier && event.name == CODE_SELECTED;
            if registration || policy {
                let fresh = client.collateral(ip).await?;
                if fresh != supplied {
                    client.config(ip, json!({"collateral":fresh})).await?;
                    supplied = fresh;
                }
            }
        }
    }
    let mut entry = client.prepare(ip).await?;
    client
        .config(ip, json!({"cache_key":hex::encode(entry.0)}))
        .await?;
    // K3: the recorded retirement cutoff of each release read.
    let mut retire_at = HashMap::new();
    // K4, V4: the opened `effective_at` of the latest selection, while it is still to come.
    let mut due = None;
    loop {
        let event = client.next().await;
        let data = &event.data;
        // K4, V4: the first event at or after it prepares the entry again under the selected
        // policy, now in force.
        let effective = due.take_if(|at| event.block_time >= *at).is_some();
        if event.source == seller.releases && event.name == "tee.release.retiring" {
            if let (Some(release), Some(at)) =
                (data["release_id"].as_str(), data["retire_at"].as_u64())
            {
                retire_at.insert(release.to_owned(), at);
            }
            if !effective {
                continue;
            }
        }
        // P2, K4: a policy selection of the verifier prepares the entry again. V4 keys it under
        // the policy in force at its block time, so the key changes only once the selected policy
        // is in force: at once, or at its opened later `effective_at`.
        let selected = event.source == seller.verifier && event.name == CODE_SELECTED;
        if selected {
            due = seller
                .effective_at(data)
                .filter(|at| *at > event.block_time);
        }
        if !selected && !effective {
            if event.source != seller.wallet || event.name != "tee.registration" {
                continue;
            }
            let (Some(issued_at), Some(expires_at)) =
                (data["issued_at"].as_u64(), data["expires_at"].as_u64())
            else {
                continue;
            };
            let retire = data["release_id"].as_str().and_then(|id| retire_at.get(id));
            let retire = retire.copied().unwrap_or(u64::MAX);
            if !shortens(issued_at, expires_at, entry.1, retire) {
                continue;
            }
        }
        let next = client.prepare(ip).await?;
        if next.0 != entry.0 {
            client
                .config(ip, json!({"cache_key":hex::encode(next.0)}))
                .await?;
        }
        entry = next;
    }
}

/// P2, P5, V6: whether the cache entry that expires at `entry` would shorten the next V6 term,
/// renewed halfway through the registration issued at `issued_at` that expires at `expires_at`,
/// after applying the release's recorded retirement cutoff `retire_at`. The registration's
/// expiry is the least of `issued_at + registration_s`, the entry's and the cutoff (V6).
fn shortens(issued_at: u64, expires_at: u64, entry: u64, retire_at: u64) -> bool {
    if entry >= retire_at {
        // The cutoff ends the next term no later than the entry.
        return false;
    }
    if expires_at >= entry {
        // The entry ended this term, and the next one renews later.
        return true;
    }
    // Neither the entry nor the cutoff, which are later, ended this term: `registration_s` did.
    let term = expires_at.saturating_sub(issued_at);
    entry < (issued_at + term / 2).saturating_add(term)
}

/// M 3.1, 5.8: one chain read. A failed one, such as one of an event whose block has no quorum yet,
/// is repeated after a pause of 1 s, each further one in a row after a pause 1 s longer.
async fn read_chain(chain: &dyn Chain) -> ChainUpdate {
    let mut pause = Pause::default();
    loop {
        match chain.next_events().await {
            Ok(update) => return update,
            Err(error) => println!("a read of the event view failed: {error}"),
        }
        pause.next().await;
    }
}

/// The pauses between failures in a row: 1 s, then each 1 s longer.
#[derive(Default)]
struct Pause(Duration);
impl Pause {
    async fn next(&mut self) {
        self.0 += Duration::from_secs(1);
        tokio::time::sleep(self.0).await;
    }
}

struct Client<'a> {
    chain: &'a dyn Chain,
    miner: &'a dyn Miner,
    vendor: &'a dyn Vendor,
    seller: &'a Seller,
    observe: &'a (dyn Fn(&[Event], u64) + Send + Sync),
    /// The ids of the events read: a chain read may bring them again.
    seen: HashSet<Vec<u8>>,
    pending: VecDeque<Event>,
    /// V4, V7: observed cache entries expire at these finalized chain times.
    cache_expiries: BTreeSet<u64>,
    /// The newest block time read, in milliseconds.
    block_ms: u64,
    /// P13: the client's clock, as the seller program's guest clock: the block time of its last
    /// setting, in milliseconds, and the moment of that setting.
    clock: Option<(u64, Instant)>,
    wallet: &'a WalletNonce,
}

impl Client<'_> {
    /// One chain read: its new events, its newest block time, the client's clock and the wallet's
    /// newest nonce; it writes each attempt summary of the owner's order to the log (W6).
    async fn read(&mut self) {
        let update = read_chain(self.chain).await;
        self.block_ms = self.block_ms.max(update.block_time_ms);
        // P13: set to the newest block's time if that is later, never set back.
        if self.clock.is_none() || update.block_time_ms > self.clock_ms() {
            self.clock = Some((update.block_time_ms, Instant::now()));
        }
        let fresh: Vec<Event> = update
            .events
            .into_iter()
            .filter(|event| self.seen.insert(event.id.clone()))
            .collect();
        self.wallet.observe(&fresh, &self.seller.wallet);
        (self.observe)(&fresh, update.block_time_ms);
        for event in fresh {
            if event.source == self.seller.verifier && event.name == "tee.collateral" {
                if let Some(expiry) = event.data["expires_at"].as_u64() {
                    self.cache_expiries.insert(expiry);
                }
            }
            if let Some(line) = self.seller.summary(&event) {
                println!("{line}");
            }
            self.pending.push_back(event);
        }
    }

    /// P13: the client's clock in milliseconds, which runs on between reads.
    fn clock_ms(&self) -> u64 {
        self.clock.map_or(0, |(ms, set)| {
            let ran = u64::try_from(set.elapsed().as_millis()).unwrap_or(u64::MAX);
            ms.saturating_add(ran)
        })
    }

    /// The next event that no earlier read brought.
    async fn next(&mut self) -> Event {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return event;
            }
            self.read().await;
        }
    }

    /// P2, V4: prepares the vendor's newest collateral of the machine's report through the seller
    /// wallet until the verifier contract has its entry, and gives the key and expiry.
    async fn prepare(&mut self, ip: IpAddr) -> Result<([u8; 32], u64), String> {
        // P2, K4: the events read meanwhile that are not the call's own outcome, which the
        // caller then reads in their order (policy selections, registrations, retirements).
        let mut kept = Vec::new();
        loop {
            let evidence = self.evidence(ip).await?;
            let envelope = serde_json::from_value(evidence.clone())
                .map_err(|_| "the miner's evidence is malformed")?;
            let collateral = self.fetch(&envelope).await?;
            let call = WalletCall {
                to: self.seller.verifier,
                method: PREPARE.into(),
                body: json!({"evidence":evidence,"collateral":collateral}),
                value: 0, // WalletCall supplies the whole fixed V4 attachment.
            };
            self.cache_expiries.retain(|at| *at > self.block_ms / 1000);
            // G6, P19: the verifier's funding before the call executes, the baseline of a
            // refusal for its funding.
            let funded = self.chain.wallet_balance(self.seller.verifier).await;
            let refusal = match self.send(&call, &mut kept).await? {
                Ok(entry) => {
                    for event in kept.into_iter().rev() {
                        self.pending.push_front(event);
                    }
                    return Ok(entry);
                }
                Err(refusal) => refusal,
            };
            if refusal.data["status"] == FULL {
                // V7, P19: an observed entry's expiry frees capacity on the next write.
                self.cache_expiries.retain(|at| *at > refusal.block_time);
                while self
                    .cache_expiries
                    .first()
                    .is_none_or(|at| *at > self.block_ms / 1000)
                {
                    self.read().await;
                    self.cache_expiries.retain(|at| *at > refusal.block_time);
                }
            } else if refusal.data["status"] == FROZEN {
                // G6, P19: the verifier refused the internal delivery. Wait for
                // an increase in its observed native funding before another paid send.
                let verifier = self.seller.verifier;
                let mut balance = funded;
                loop {
                    self.read().await;
                    if let Some(current) = self.chain.wallet_balance(verifier).await {
                        if balance.is_some_and(|previous| current > previous) {
                            break;
                        }
                        balance = Some(current);
                    }
                }
            } else {
                // P2: a lasting refusal goes out again only after the verifier's next policy
                // selection (K4); a new input of the operator is a new run.
                loop {
                    let event = self.next().await;
                    let selected =
                        event.source == self.seller.verifier && event.name == CODE_SELECTED;
                    kept.push(event);
                    if selected {
                        break;
                    }
                }
            }
        }
    }

    /// P2, V10: the original public collateral of the machine's fresh report.
    async fn collateral(&mut self, ip: IpAddr) -> Result<Value, String> {
        let evidence = self.evidence(ip).await?;
        let envelope =
            serde_json::from_value(evidence).map_err(|_| "the miner's evidence is malformed")?;
        let collateral = self.fetch(&envelope).await?;
        serde_json::to_value(collateral).map_err(|_| "the vendor's collateral is not JSON".into())
    }

    /// T §9.3, §14 step 3: the miner's evidence for a fresh nonce, asked again after the next chain
    /// read while the miner answers `503 not_ready`.
    async fn evidence(&mut self, ip: IpAddr) -> Result<Value, String> {
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        let mut pause = Pause::default();
        loop {
            match self.miner.attest(ip, nonce).await {
                Ok(Some(evidence)) => return Ok(evidence),
                Ok(None) => self.read().await,
                Err(failure) => self.pass(failure, &mut pause).await?,
            }
        }
    }

    /// P2, V10: the collateral of `envelope` from its chip vendor.
    async fn fetch(&mut self, envelope: &EvidenceEnvelope) -> Result<Collateral, String> {
        let mut pause = Pause::default();
        loop {
            match self.vendor.collateral(envelope).await {
                Ok(collateral) => return Ok(collateral),
                Err(failure) => self.pass(failure, &mut pause).await?,
            }
        }
    }

    /// P2, P19: a transient failure passes before the next try: the pause, then one read of the
    /// chain, so that the event view goes on. A definitive one is the error.
    async fn pass(&mut self, failure: Failure, pause: &mut Pause) -> Result<(), String> {
        let Failure::Transient(error) = failure else {
            return Err(failure.into());
        };
        println!("tried again after a pause: {error}");
        pause.next().await;
        self.read().await;
        Ok(())
    }

    /// W1, P2: sends `call` through the seller wallet until it has an outcome, and gives the key
    /// and the expiry of its entry, or its native refusal event (G11); it keeps in `kept` every
    /// event that it reads and that is not that outcome.
    async fn send(
        &mut self,
        call: &WalletCall,
        kept: &mut Vec<Event>,
    ) -> Result<Result<([u8; 32], u64), Event>, String> {
        let wallet = hex::encode(self.seller.wallet);
        let verifier = hex::encode(self.seller.verifier);
        // P2: the block of a send that the node did not take, which a newer block must follow.
        let mut untaken = 0;
        'send: loop {
            // W1, P13: the ingress nonce strictly increases above the client's clock, which a chain
            // read right before each nonce sets.
            self.read().await;
            while self.block_ms <= untaken {
                self.read().await;
            }
            // V4: a wallet that cannot attach the call's fixed value consumes the message and sends
            // nothing, so no event would answer it. An unknown balance does not hold the call.
            let needed = tariff(method_id(PREPARE)) + call.value;
            let mut short = None;
            while let Some(held) = self
                .chain
                .wallet_balance(self.seller.wallet)
                .await
                .filter(|held| *held < needed)
            {
                if short.replace(held) != Some(held) {
                    println!(
                        "{PREPARE} waits for funds: the seller wallet holds {held} of the {needed} \
                         SHELL base units that it attaches"
                    );
                }
                self.read().await;
            }
            let sending = self.wallet.sending.lock().await;
            let nonce = self
                .wallet
                .next(self.clock_ms())
                .ok_or("the wallet nonce overflows")?;
            let key = &self.seller.wallet_key;
            // P19: a send without the node's refusal may still run, so its outcome decides it.
            let submitted = self.chain.wallet_send(key, nonce, call.clone()).await;
            drop(sending);
            let queued = match submitted {
                Err(tee_seller::SendError::Refused(error)) => {
                    // P2: sent again at the first newer block.
                    println!("{PREPARE} of nonce {nonce} was not sent: {error}");
                    untaken = self.block_ms;
                    continue;
                }
                Err(tee_seller::SendError::Unknown {
                    message_hash: Some(hash),
                    node: Some(node),
                }) => Some((node, hash)),
                _ => None,
            };
            // G11: the outcome of the call follows the wallet's `tee.wallet.sent` of its nonce.
            let mut sent = false;
            loop {
                let Some(event) = self.pending.pop_front() else {
                    // P19: a call without its outcome is never sent again on silence: absence of
                    // its `tee.wallet.sent`, even past its expiry, does not prove non-execution.
                    // Only the queuing node's answer that the message left its queue without
                    // being consumed (AVM SDK `statuses-and-errors.md`) lets it go out again,
                    // asked once per read of the event view.
                    if let (false, Some((node, hash))) = (sent, &queued) {
                        if let Some(error) = self.chain.message_status(node, hash).await {
                            println!("{PREPARE} of nonce {nonce} was not consumed: {error}");
                            untaken = self.block_ms;
                            continue 'send;
                        }
                    }
                    self.read().await;
                    continue;
                };
                let (data, of_wallet) = (&event.data, event.source == self.seller.wallet);
                if of_wallet && event.name == "tee.wallet.sent" {
                    let of_nonce = data["nonce"].as_u64();
                    if of_nonce == Some(nonce) && data["to"] == verifier {
                        sent = true;
                        continue;
                    }
                    if !sent && of_nonce > Some(nonce) {
                        // W1: a higher nonce of the wallet first, so the call can no longer run.
                        println!("{PREPARE} of nonce {nonce} can no longer run: sent again");
                        kept.push(event);
                        break;
                    }
                } else if sent
                    && event.source == self.seller.verifier
                    && event.name == "tee.collateral"
                    && data["caller"] == wallet
                {
                    let key = data["cache_key"]
                        .as_str()
                        .and_then(|key| hex::decode(key).ok());
                    return match (
                        key.and_then(|key| key.try_into().ok()),
                        data["expires_at"].as_u64(),
                    ) {
                        (Some(key), Some(expires_at)) => Ok(Ok((key, expires_at))),
                        _ => Err("the verifier contract's tee.collateral is malformed".into()),
                    };
                } else if of_wallet
                    && event.name == "tee.call.failed"
                    && data["to"] == verifier
                    && data["nonce"].as_u64() == Some(nonce)
                {
                    println!(
                        "{PREPARE} of nonce {nonce} was refused: status {}",
                        data["status"]
                    );
                    return Ok(Err(event));
                }
                kept.push(event);
            }
        }
    }

    /// P2: `config` with the machine's address and its collateral input, the raw collateral or
    /// the entry's key.
    async fn config(&mut self, ip: IpAddr, input: Value) -> Result<(), String> {
        let mut config = json!({"address":SocketAddr::new(ip, BUYER_PORT).to_string(),
            "models":self.seller.models});
        if let (Some(config), Some(input)) = (config.as_object_mut(), input.as_object()) {
            config.extend(input.clone());
        }
        let config = serde_json::to_vec(&config).map_err(|_| "config is not JSON")?;
        let mut pause = Pause::default();
        while let Err(failure) = self.miner.config(ip, &config).await {
            self.pass(failure, &mut pause).await?;
        }
        Ok(())
    }
}
