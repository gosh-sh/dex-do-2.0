//! Local wallet, book and stream doubles for the opt-in test binary.
//!
//! These fixtures authenticate miner statements, but do not implement AVM
//! contracts, standard wallets, attestation policy or hardware qualification.
use crate::{
    state::{decode_hex, provider_digest, request_context, strict_json},
    Chain, ChainUpdate, Event, Fees, GuestClock, Identities, Runtime, Seller, TlsIdentity,
    WalletCall,
};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicI64, Ordering::SeqCst},
        Arc, Mutex, OnceLock, Weak,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tee_miner_provider_api::endpoint::canonical_endpoint;

pub const MODEL: &str = "gpt-oss-20b";
pub const PROFILE: &str = "https://api.groq.com/openai/v1";
/// The stand's profile id and first model, from the miner's readiness; the
/// default test profile's otherwise.
static STAND: OnceLock<(String, String)> = OnceLock::new();
fn profile() -> &'static str {
    STAND.get().map_or(PROFILE, |stand| stand.0.as_str())
}
fn model() -> &'static str {
    STAND.get().map_or(MODEL, |stand| stand.1.as_str())
}
pub const PARAMETERS: [u8; 64] = [0x21; 64];
pub const VERIFIER: [u8; 64] = [0x22; 64];
pub const BOOK: [u8; 64] = [0x23; 64];
pub const STREAM: [u8; 64] = {
    let mut address = [0x24; 64];
    let mut i = 0;
    while i < 32 {
        address[i] = BOOK[i];
        i += 1;
    }
    address
};
pub const SELLER_WALLET: [u8; 64] = [0x25; 64];
pub const BUYER_WALLET: [u8; 64] = [0x26; 64];
/// The contract with the deployer and miner code (P17).
pub const RELEASES: [u8; 64] = [0x27; 64];
pub const PLATFORM: &str = "local-test-only";
pub const CONTEXT_LENGTH: u32 = 4096;
/// G8 deal fee of these doubles: init 10, callback 5, rent 2, payout 3 and the terminal routes.
pub const DEAL_NETWORK_FEE: u64 = 20 + tee_market_api::STREAM_TERMINAL_ROUTES as u64;
/// G8, B1: `offer_rent` for the `offer_lifetime_s` of these doubles, 300 s,
/// exactly what the book charges (`tee_market_api::book::offer_rent`).
pub const OFFER_RENT: u64 = tee_market_api::book::offer_rent(300) as u64;
const PAYOUT_FEE: u64 = 3;
/// The public X25519 key of the test buyer's one-time private key, 32 bytes
/// of 0x32; the local buyer harness holds that private key (C2).
pub const BUYER_BOX_PUBKEY: &str =
    "59d9225473451efffe6b36dbcaefdbf7b1895de62084509a7f5b58bf01d06418";
pub const FUNDED: u64 = 1_000_000;
const PRICES: [u64; 3] = [1_000_000, 250_000, 2_000_000];
const WALLET_DATA: &[u8] = b"LOCAL TEST-ONLY WALLET FORMAT";

pub fn wallet_key() -> [u8; 32] {
    SigningKey::from_bytes(&[0x69; 32])
        .verifying_key()
        .to_bytes()
}

/// B5: the packed `terms` of `tee.stream.deployed`.
pub fn terms(miner: [u8; 32], tls: [u8; 32]) -> String {
    deal_terms(STREAM, miner, tls, PRICES, CONTEXT_LENGTH, profile())
}

fn deal_terms(
    stream: [u8; 64],
    miner: [u8; 32],
    tls: [u8; 32],
    prices: [u64; 3],
    length: u32,
    provider: &str,
) -> String {
    let mut bytes = stream[32..].to_vec();
    bytes.extend_from_slice(&SELLER_WALLET);
    bytes.extend_from_slice(&BUYER_WALLET);
    bytes.extend_from_slice(
        &SigningKey::from_bytes(&[0x31; 32])
            .verifying_key()
            .to_bytes(),
    );
    bytes.extend_from_slice(&decode_hex::<32>(BUYER_BOX_PUBKEY).expect("fixed key"));
    bytes.extend_from_slice(&miner);
    bytes.extend_from_slice(&tls);
    for value in prices
        .into_iter()
        .chain([u64::from(length), 1200, 3600, 50, 1])
    {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&u128::from(FUNDED).to_be_bytes());
    // M G12: the compact deploy event names the endpoint by its digest.
    bytes.push(32);
    bytes.extend_from_slice(&provider_digest(provider));
    hex::encode(bytes)
}

pub fn buyer_signature() -> String {
    stream_signature(STREAM)
}

fn stream_signature(stream: [u8; 64]) -> String {
    let mut bytes = b"tee-market/v1/request\0".to_vec();
    bytes.extend_from_slice(&stream);
    hex::encode(
        SigningKey::from_bytes(&[0x31; 32])
            .sign(&Sha256::digest(bytes))
            .to_bytes(),
    )
}

fn wall_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// P13: the local seller's guest clock: the host clock moved by what the
/// seller program sets. It never sets the host clock.
#[derive(Default)]
struct LocalClock(AtomicI64);
impl GuestClock for LocalClock {
    fn now_ms(&self) -> u64 {
        (host_ms() as i64).saturating_add(self.0.load(SeqCst)) as u64
    }
    fn set_ms(&self, ms: u64) -> bool {
        self.0
            .store((ms as i64).saturating_sub(host_ms() as i64), SeqCst);
        true
    }
}
fn host_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// One book of the doubles: one model and the single seller's offers by provider.
struct LocalBook {
    address: [u8; 64],
    model: String,
    offers: BTreeMap<String, LocalOffer>,
}

struct LocalOffer {
    signed_at: u64,
    expires_at: u64,
    /// B1, B2: a zero count retains only the live replay bound.
    slots: u32,
    backing: u64,
}

/// One deal of the local test buyer in one book.
struct LocalDeal {
    stream: [u8; 64],
    book: usize,
    /// The provider profile whose offer the local buyer orders.
    provider: String,
    /// Every `n` below `closed_below` is closed; `used` holds the closed `n`
    /// above it, so a stand of many requests keeps only the gaps.
    closed_below: u64,
    used: BTreeSet<u64>,
    ordered: bool,
    handover_sent: bool,
    handover_backing: u64,
    last_activity: u64,
    ends_at: Option<u64>,
    done: bool,
    balance: u64,
    prices: [u64; 3],
    length: u32,
    invoices: u64,
    refusals: u64,
    amount: u64,
    /// The load stand counts the kept receipts instead of recording them.
    receipts: u64,
    /// The deal money that came in (S1, S7), and the top-ups among it.
    funded: u64,
    top_ups: u64,
    /// What the deal paid since its last top-up.
    paid_since: u64,
}

struct LocalState {
    fixed_now: Option<u64>,
    /// The block and the last event of the last read, and the wake-up of a
    /// read that waits for a newer block or a new event (`TEE_Market.md` §7:
    /// no frequent polling).
    last_read: (u64, u64),
    changed: Arc<tokio::sync::Notify>,
    /// The seller's TLS key, known once its registration is on the chain.
    tls: [u8; 32],
    nonce: u64,
    registration: Value,
    events: Vec<Event>,
    event_id: u64,
    /// The event view's lag in seconds: an event becomes readable `lag`
    /// seconds after its block, as from an event index that lags the chain.
    /// Calls, balances and native state stay current.
    lag: u64,
    /// The load stand's buyer tops each deal up after every `top_up`-th
    /// closed request with what the deal paid since its last top-up (S7);
    /// 0: never.
    top_up: u64,
    /// Sells that renewed a stored offer (P8).
    renewals: u64,
    books: Vec<LocalBook>,
    deals: Vec<LocalDeal>,
    /// Without records only the per-deal counters are kept (the load stand).
    record: bool,
    /// Refused calls by method and reason.
    rejected: BTreeMap<String, u64>,
    summary: Value,
    evidence: Option<PathBuf>,
}
impl LocalState {
    fn now(&self) -> u64 {
        self.fixed_now.unwrap_or_else(wall_time)
    }
    /// The newest block of the event view.
    fn view(&self) -> u64 {
        self.now().saturating_sub(self.lag)
    }
    fn event(&mut self, source: [u8; 64], name: &str, data: Value) {
        self.changed.notify_one();
        self.event_id += 1;
        self.events.push(Event {
            id: self.event_id.to_be_bytes().to_vec(),
            source,
            name: name.into(),
            data,
            block_time: self.now(),
        });
    }
    fn push(&mut self, name: &str, value: Value) {
        if !self.record {
            return;
        }
        self.summary[name]
            .as_array_mut()
            .expect("fixed summary array")
            .push(value);
    }
}

/// Book `j` of the load stand: book 0 is `BOOK`.
fn book_address(j: usize) -> [u8; 64] {
    let mut address = BOOK;
    if j > 0 {
        address[63] = 0x80 | j as u8;
        if j >= 128 {
            address[55..63].copy_from_slice(&((j >> 7) as u64).to_be_bytes());
        }
    }
    address
}

/// Deal `i` of the load stand: deal 0 is `STREAM`.
fn deal_stream(i: usize) -> [u8; 64] {
    let mut stream = STREAM;
    if i > 0 {
        stream[56..].copy_from_slice(&(i as u64).to_be_bytes());
    }
    stream
}

/// A bounded local fixture, deliberately absent from default builds.
pub struct LocalChain {
    miner: [u8; 32],
    state: Mutex<LocalState>,
    /// The seller runtime, whose kept receipts the evidence records (P11).
    runtime: OnceLock<Weak<Runtime>>,
}

impl LocalChain {
    /// Without the seller's registration: the seller program's TLS key
    /// exists only after its start (P1); `register` adds it.
    pub fn new(miner: [u8; 32]) -> Self {
        Self::construct(
            miner,
            None,
            None,
            &[model().into()],
            vec![(0, profile().into())],
            true,
        )
    }
    pub fn new_at(miner: [u8; 32], tls: [u8; 32], now: u64) -> Self {
        Self::construct(
            miner,
            Some(tls),
            Some(now),
            &[MODEL.into()],
            vec![(0, PROFILE.into())],
            true,
        )
    }
    /// The load stand: one book per model and `deals` deals assigned to the
    /// books in turn, and to the providers in turn within each book, with
    /// per-deal counters instead of records; `register` adds the seller's
    /// registration.
    pub fn new_load(
        miner: [u8; 32],
        models: &[String],
        providers: &[String],
        deals: usize,
    ) -> Self {
        let routes = (0..deals)
            .map(|i| {
                (
                    i % models.len(),
                    providers[i / models.len() % providers.len()].clone(),
                )
            })
            .collect();
        Self::construct(miner, None, None, models, routes, false)
    }
    fn construct(
        miner: [u8; 32],
        tls: Option<[u8; 32]>,
        fixed_now: Option<u64>,
        models: &[String],
        routes: Vec<(usize, String)>,
        record: bool,
    ) -> Self {
        let now = fixed_now.unwrap_or_else(wall_time);
        let books = models
            .iter()
            .enumerate()
            .map(|(j, model)| LocalBook {
                address: book_address(j),
                model: model.clone(),
                offers: BTreeMap::new(),
            })
            .collect();
        let deals = routes
            .into_iter()
            .enumerate()
            .map(|(i, (book, provider))| LocalDeal {
                stream: deal_stream(i),
                book,
                provider,
                closed_below: 1,
                used: BTreeSet::new(),
                ordered: false,
                handover_sent: false,
                handover_backing: 0,
                last_activity: now,
                ends_at: None,
                done: false,
                balance: FUNDED,
                prices: PRICES,
                length: CONTEXT_LENGTH,
                invoices: 0,
                refusals: 0,
                amount: 0,
                receipts: 0,
                funded: FUNDED,
                top_ups: 0,
                paid_since: 0,
            })
            .collect();
        let mut state = LocalState {
            fixed_now,
            last_read: (0, 0),
            changed: Arc::new(tokio::sync::Notify::new()),
            tls: [0; 32],
            nonce: 0,
            registration: Value::Null,
            events: Vec::new(),
            event_id: 0,
            lag: 0,
            top_up: 0,
            renewals: 0,
            books,
            deals,
            record,
            rejected: BTreeMap::new(),
            summary: json!({"local_not_tee":true,"real_contracts":false,
                "model":model(),"profile":profile(),"offers":[],"invoices":[],
                "closed":[],"mining":[],"calls":[],"refunds":[],"handovers":[],"receipts":[],
                "handover_fees":[]}),
            evidence: None,
        };
        state.event(
            PARAMETERS,
            "tee.params.tuning",
            json!({"tuning":{
            "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5},
            "recovery_share_percent":5,"deal_ahead":10,"rank_window_s":1800}}),
        );
        let market = json!({"offer_lifetime_s":300,"closing_s":1200,"stream_idle_s":3600,
            "book_keep":0,"top_up":0,"commission_bp":50,"referral_bp":0});
        state.event(PARAMETERS, "tee.params.market", json!({"market":market}));
        state.event(
            RELEASES,
            "tee.release.admitted",
            json!({"release_id":hex::encode([0x42;32]),"platform":PLATFORM,
                "measurements_sha256":hex::encode([0x43;32])}),
        );
        if let Some(tls) = tls {
            Self::registered(miner, &mut state, tls);
        }
        for (j, model) in models.iter().enumerate() {
            state.event(
                book_address(j),
                "tee.book.created",
                json!({
                "model_hash":hex::encode(Sha256::digest(model.as_bytes())),"flags":0}),
            );
        }
        // This history is in complete seconds before the seller program starts.
        for event in &mut state.events {
            event.block_time = now.saturating_sub(1);
        }
        Self {
            miner,
            state: Mutex::new(state),
            runtime: OnceLock::new(),
        }
    }
    /// The seller's registration with its TLS key `tls`, valid for a day.
    pub fn register(&self, tls: [u8; 32]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::registered(self.miner, &mut state, tls);
        // As the history: in a complete second, so the next read delivers it
        // before any tick of the started seller program.
        let complete = state.view().saturating_sub(1);
        if let Some(event) = state.events.last_mut() {
            event.block_time = complete;
        }
    }
    fn registered(miner: [u8; 32], state: &mut LocalState, tls: [u8; 32]) {
        // Issued at the seller's view: no newer than what it can read.
        let now = state.view();
        state.tls = tls;
        state.registration = json!({
            "wallet_pubkey":hex::encode(wallet_key()), "miner_pubkey":hex::encode(miner),
            "tls_spki_sha256":hex::encode(tls), "platform":"local-test-only",
            "release_id":hex::encode([0x42;32]), "issued_at":now,
            "expires_at":now.saturating_add(86400)
        });
        let registration = state.registration.clone();
        state.event(SELLER_WALLET, "tee.registration", registration);
    }

    /// The event view lags the chain by `lag` seconds; the history before
    /// the seller program's start stays readable at its start.
    pub fn set_lag(&self, lag: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.lag = lag;
        for event in &mut state.events {
            event.block_time = event.block_time.saturating_sub(lag);
        }
    }
    /// The load stand's buyer tops each deal up after every `every`-th
    /// closed request (S7, C10), while its other requests are in flight.
    pub fn set_top_up(&self, every: u64) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).top_up = every;
    }
    pub fn set_now(&self, now: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.fixed_now = Some(now);
        state.changed.notify_one();
    }
    pub fn registration(&self) -> Value {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .registration
            .clone()
    }
    pub fn set_registration(&self, registration: Value) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.check_registration(&registration, state.tls, state.now())?;
        state.registration = registration.clone();
        state.event(SELLER_WALLET, "tee.registration", registration);
        Ok(())
    }
    fn check_registration(
        &self,
        registration: &Value,
        tls: [u8; 32],
        now: u64,
    ) -> Result<(), String> {
        if registration["wallet_pubkey"] != hex::encode(wallet_key())
            || registration["miner_pubkey"] != hex::encode(self.miner)
            || registration["tls_spki_sha256"] != hex::encode(tls)
            || number(registration, "issued_at")? > now
            || number(registration, "expires_at")? <= now
        {
            return Err("inactive local registration".into());
        }
        Ok(())
    }
    pub fn summary(&self) -> Value {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .summary
            .clone()
    }
    /// The number of deals with their handover on chain.
    pub fn handed_over(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.deals.iter().filter(|d| d.handover_sent).count()
    }
    /// The per-deal counters of the load stand and the refused calls.
    pub fn load_summary(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let deals: Vec<Value> = state
            .deals
            .iter()
            .map(|d| {
                json!({"stream":hex::encode(d.stream),"model":state.books[d.book].model,"provider":d.provider,
                "handover":d.handover_sent,"invoices":d.invoices,"refusals":d.refusals,
                "amount":d.amount,"balance":d.balance,"receipts":d.receipts,
                "funded":d.funded,"top_ups":d.top_ups})
            })
            .collect();
        json!({"local_not_tee":true,"rejected":state.rejected,"renewals":state.renewals,
            "deals":deals,"kept_receipts":state.summary["receipts"]})
    }
    /// What the doubles keep per closed request: the closed `n` above each
    /// deal's contiguous prefix and the recorded receipts.
    pub fn retained_requests(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.deals.iter().map(|d| d.used.len()).sum::<usize>()
            + state.summary["receipts"].as_array().map_or(0, Vec::len)
    }

    /// Accept one fixture wallet ingress and apply its inner contract checks.
    /// The nonce is consumed even if the inner contract refuses the message.
    pub fn validate_call(&self, nonce_ms: u64, call: &WalletCall) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let result = self.apply_call(&mut state, nonce_ms, call);
        if let Err(error) = &result {
            *state
                .rejected
                .entry(format!("{}: {error}", call.method))
                .or_default() += 1;
        }
        result
    }

    fn apply_call(
        &self,
        state: &mut LocalState,
        nonce_ms: u64,
        call: &WalletCall,
    ) -> Result<(), String> {
        if nonce_ms <= state.nonce {
            return Err("local wallet ingress nonce did not strictly increase".into());
        }
        state.nonce = nonce_ms;
        // W1: the wallet executed the `send` with this ingress nonce, before
        // the call that it sent.
        state.event(
            SELLER_WALLET,
            "tee.wallet.sent",
            json!({"nonce":nonce_ms,"to":hex::encode(call.to),"value":call.value.to_string()}),
        );
        let now = state.now();
        if call.value != 0 && call.method != "sell" {
            return Err("unexpected value in local fixture call".into());
        }
        let mut body = call.body.clone();
        if matches!(call.method.as_str(), "sell" | "invoice") {
            self.check_registration(&state.registration, state.tls, now)?;
            if !body.is_object() {
                return Err("malformed local wallet body".into());
            }
            body["wallet_pubkey"] = json!(hex::encode(wallet_key()));
            body["registration"] = state.registration.clone();
        }
        let book = state.books.iter().position(|b| b.address == call.to);
        let deal = state.deals.iter().position(|d| d.stream == call.to);
        match (call.method.as_str(), book, deal) {
            ("sell", Some(book), _) => self.sell(state, book, &body, call.value, now)?,
            ("withdraw", Some(book), _) => {
                let provider = text(&body, "provider")?;
                if !canonical_endpoint(provider) {
                    return Err("invalid local book provider".into());
                }
                Self::delete_offer(state, book, provider);
            }
            ("handover", _, Some(deal)) => self.handover(state, deal, &body, now)?,
            ("invoice" | "refusal", _, Some(deal)) => {
                self.certificate(state, deal, &call.method, &body, now)?;
            }
            ("close", _, Some(deal)) => Self::close(state, deal, &body, now)?,
            _ => return Err("unsupported local fixture contract call".into()),
        }
        state.push(
            "calls",
            json!({"nonce_ms":nonce_ms,"method":call.method,
            "to":hex::encode(call.to)}),
        );
        if let Some(path) = &state.evidence {
            atomic_json(path, &state.summary)?;
        }
        Ok(())
    }

    /// B1, B2 and, while authorized slots remain, the order of each unordered
    /// deal of the local test buyer in this book (B4, B5).
    fn sell(
        &self,
        state: &mut LocalState,
        book: usize,
        body: &Value,
        value: u128,
        now: u64,
    ) -> Result<(), String> {
        let offer = &body["offer"];
        let prices: [u64; 3] = serde_json::from_value(offer["prices"].clone())
            .map_err(|_| "malformed local offer prices")?;
        let provider = text(offer, "provider")?;
        let length = u32::try_from(number(offer, "context_length")?)
            .map_err(|_| "malformed local offer length")?;
        let signed_at = number(body, "signed_at")?;
        let add_slots =
            u32::try_from(number(body, "add_slots")?).map_err(|_| "malformed local offer slots")?;
        let backing = number(body, "slot_backing")?;
        let expires_at = number(body, "expires_at")?;
        let boost = [
            number(body, "boost_previous_signed_at")?,
            number(body, "boost_through")?,
        ];
        let previous = state.books[book]
            .offers
            .get(provider)
            .filter(|last| last.expires_at > now);
        if offer.as_object().is_none_or(|o| o.len() != 3)
            || prices[1] > prices[0]
            || length == 0
            || !canonical_endpoint(provider)
            || signed_at.saturating_add(300) <= now
            || expires_at <= now
            || expires_at > signed_at.saturating_add(300)
            || backing < DEAL_NETWORK_FEE
            || previous.is_some_and(|last| {
                signed_at <= last.signed_at
                    || expires_at < last.expires_at
                    || (last.slots > 0 && backing != last.backing)
            })
        {
            return Err("invalid local book offer".into());
        }
        // B1, B2: fund exactly the signed increment above `offer_rent`.
        let deposit = u64::try_from(value)
            .ok()
            .and_then(|value| value.checked_sub(OFFER_RENT))
            .ok_or("local book offer funds below the offer rent")?;
        let slots = previous
            .map_or(0, |last| last.slots)
            .checked_add(add_slots)
            .filter(|slots| *slots > 0)
            .ok_or("invalid local book offer slots")?;
        u64::from(add_slots)
            .checked_mul(backing)
            .filter(|funds| *funds <= deposit)
            .ok_or("local book offer funds below the signed backing")?;
        let funds = u64::from(slots)
            .checked_mul(backing)
            .ok_or("local book offer backing overflows")?;
        let address = state.books[book].address;
        // M G10: the v3 offer preimage with the exact canonical endpoint.
        let mut bytes = b"tee-market/v3/offer\0".to_vec();
        bytes.extend_from_slice(&address);
        bytes.extend_from_slice(&wallet_key());
        for price in prices {
            bytes.extend_from_slice(&price.to_be_bytes());
        }
        bytes.push(provider.len() as u8);
        bytes.extend_from_slice(provider.as_bytes());
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&add_slots.to_be_bytes());
        bytes.extend_from_slice(&u128::from(backing).to_be_bytes());
        for value in [expires_at, boost[0], boost[1], signed_at] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        verify(self.miner, &bytes, text(body, "offer_sig")?)?;
        if previous.is_some_and(|last| last.slots > 0) {
            state.renewals += 1;
        }
        let offers = &mut state.books[book].offers;
        offers.retain(|_, offer| offer.slots > 0 || offer.expires_at > now);
        offers.insert(
            provider.into(),
            LocalOffer {
                signed_at,
                expires_at,
                slots,
                backing,
            },
        );
        let mut stored = body.clone();
        stored["funds"] = json!(funds);
        state.push("offers", stored);
        let encoded_prices: Vec<u8> = prices.into_iter().flat_map(u64::to_be_bytes).collect();
        state.event(address, "tee.offer.stored", json!({
            "seller_wallet":hex::encode(SELLER_WALLET),"wallet_pubkey":hex::encode(wallet_key()),
            "miner_pubkey":hex::encode(self.miner),"tls_spki_sha256":hex::encode(state.tls),
            "prices":hex::encode(encoded_prices),"provider":hex::encode(provider_digest(provider)),
            "context_length":length,"signed_at":signed_at,"offer_sig":body["offer_sig"],
            "expires_at":expires_at,
        }));
        // The scripted stand buyer orders each deal from its provider's offer.
        for deal in 0..state.deals.len() {
            let Some(offer) = state.books[book].offers.get_mut(provider) else {
                break;
            };
            if state.deals[deal].book != book
                || state.deals[deal].provider != provider
                || state.deals[deal].ordered
                || offer.slots == 0
            {
                continue;
            }
            // B5: the order takes one frozen allotment from the offer.
            let exhausted = offer.slots == 1;
            if !exhausted {
                offer.slots -= 1;
            }
            let entry = &mut state.deals[deal];
            let stream = entry.stream;
            entry.ordered = true;
            entry.handover_backing = offer.backing;
            entry.prices = prices;
            entry.length = length;
            let terms = deal_terms(stream, self.miner, state.tls, prices, length, provider);
            state.event(address, "tee.stream.deployed", json!({"terms":terms}));
            if exhausted {
                Self::delete_offer(state, book, provider);
            }
            state.event(stream, "tee.stream.funded", json!({"amount":FUNDED}));
        }
        Ok(())
    }

    /// B1, B3: the offer leaves the book and its signed expiry still bounds replays.
    fn delete_offer(state: &mut LocalState, book: usize, provider: &str) {
        let book = &mut state.books[book];
        if let Some(offer) = book
            .offers
            .get_mut(provider)
            .filter(|offer| offer.slots > 0)
        {
            offer.slots = 0;
            let (address, signed_at) = (book.address, offer.signed_at);
            state.event(
                address,
                "tee.offer.deleted",
                json!({"seller_wallet":hex::encode(SELLER_WALLET),"provider":hex::encode(provider_digest(provider)),
                    "signed_at":signed_at}),
            );
        }
    }

    /// S9: a miner-signed handover of a deal that is not done and, if it is
    /// closing, not past `ends_at`; only the first returns the handover fee.
    fn handover(
        &self,
        state: &mut LocalState,
        deal: usize,
        body: &Value,
        now: u64,
    ) -> Result<(), String> {
        let stream = state.deals[deal].stream;
        let entry = &state.deals[deal];
        if !entry.ordered {
            return Err("no local stream".into());
        }
        if entry.done || entry.ends_at.is_some_and(|end| now > end) {
            return Err("closed".into());
        }
        let first = !entry.handover_sent;
        let enc = decode_hex::<32>(text(body, "enc")?).map_err(|_| "malformed")?;
        let ciphertext = hex::decode(text(body, "ciphertext")?)
            .ok()
            // A longer ciphertext's event exceeds the AVM limit (S9, §3.1).
            .filter(|c| (16..=299).contains(&c.len()))
            .ok_or("malformed")?;
        let mut bytes = b"tee-market/v1/handover\0".to_vec();
        bytes.extend_from_slice(&stream);
        bytes.extend_from_slice(&enc);
        bytes.extend_from_slice(&ciphertext);
        verify(self.miner, &bytes, text(body, "miner_sig")?).map_err(|_| "bad_handover")?;
        if first {
            let fee = entry.handover_backing - PAYOUT_FEE;
            state.deals[deal].handover_sent = true;
            state.push("handover_fees", json!(fee));
        }
        let event = json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),
            "miner_sig":text(body, "miner_sig")?});
        state.push("handovers", event.clone());
        state.event(stream, "tee.stream.handover", event);
        Ok(())
    }

    fn certificate(
        &self,
        state: &mut LocalState,
        deal: usize,
        method: &str,
        body: &Value,
        now: u64,
    ) -> Result<(), String> {
        let n = number(body, "n")?;
        let entry = &state.deals[deal];
        let (stream, book) = (entry.stream, entry.book);
        if n == 0
            || !entry.handover_sent
            || n < entry.closed_below
            || entry.used.contains(&n)
            || entry.done
            || entry.ends_at.is_some_and(|end| now > end)
        {
            return Err("closed local stream request".into());
        }
        let model = state.books[book].model.clone();
        let cert = &body["cert"];
        let bytes = decode_hex::<123>(text(cert, "preimage")?)
            .map_err(|_| "malformed local certificate")?;
        let status = bytes[120];
        if &bytes[..4] != b"TMU3"
            || bytes[4..36] != self.miner
            || bytes[36..68] != request_context(stream, n)
            || bytes[68..100] != <[u8; 32]>::from(Sha256::digest(model.as_bytes()))
            || (method == "invoice" && !matches!(status, 1 | 6))
            || (method == "refusal" && !matches!(status, 3..=5))
        {
            return Err("invalid local stream certificate binding or status".into());
        }
        verify(self.miner, &bytes, text(cert, "sig")?)?;
        let field =
            |offset| u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("fixed TMU3"));
        let (input, output, cached) = (field(100), field(104), field(108));
        if cached > input {
            return Err("invalid local certificate cache count".into());
        }
        let entry = &mut state.deals[deal];
        let amount = if method == "invoice" {
            let [input_price, cached_price, output_price] = entry.prices.map(u128::from);
            let amount = ((input - cached) as u128 * input_price
                + cached as u128 * cached_price
                + output as u128 * output_price)
                / 1_000_000;
            amount
                .min(u128::from(entry.length) * input_price.max(output_price) / 1_000_000)
                .min(entry.balance.saturating_sub(PAYOUT_FEE) as u128) as u64
        } else {
            0
        };
        // S3, G8: the stream pays only the actual payment; a request carries no
        // synthetic network fee, and a refusal sends nothing.
        entry.balance = entry.balance.saturating_sub(amount);
        entry.used.insert(n);
        while entry.used.remove(&entry.closed_below) {
            entry.closed_below += 1;
        }
        entry.last_activity = now;
        if method == "invoice" {
            entry.invoices += 1;
            entry.amount += amount;
        } else {
            entry.refusals += 1;
        }
        entry.paid_since += amount;
        // S7: the buyer's `next` to an open deal; the money counts in the
        // native balance at once and its event follows in the view.
        let top_up = (state.top_up > 0
            && (entry.invoices + entry.refusals).is_multiple_of(state.top_up)
            && entry.paid_since > 0
            && entry.ends_at.is_none())
        .then(|| std::mem::take(&mut entry.paid_since));
        if let Some(money) = top_up {
            entry.balance += money;
            entry.funded += money;
            entry.top_ups += 1;
        }
        let address = state.books[book].address;
        let summary = json!({"stream":hex::encode(stream),"seller_wallet":hex::encode(SELLER_WALLET),
            "n":n,"status":status,"code":u16::from_be_bytes([bytes[121],bytes[122]]),
            "input":input,"cached":cached,"output":output,"first_token_ms":field(112),
            "generation_ms":field(116),"amount":amount});
        if method == "invoice" {
            state.push(
                "invoices",
                json!({"n":n,"cert":cert,"signature_valid":true,
                "wallet_pubkey":body["wallet_pubkey"],"registration":body["registration"],
                "amount":amount,"model":model}),
            );
            state.push("mining", json!({"model_hash":hex::encode(Sha256::digest(model.as_bytes())),
                "seller_wallet":hex::encode(SELLER_WALLET),"input":input,"cached":cached,"output":output}));
        }
        state.push("closed", summary.clone());
        state.event(address, "tee.request.closed", summary);
        if let Some(money) = top_up {
            state.event(stream, "tee.stream.funded", json!({"amount":money}));
        }
        // P11: the receipt kept with this certificate, recorded before the
        // seller program reads the closing event; the load stand records it too.
        if let Some(receipt) = self
            .runtime
            .get()
            .and_then(Weak::upgrade)
            .and_then(|runtime| runtime.kept_receipt(&stream, n))
        {
            if state.record {
                state.summary["receipts"]
                    .as_array_mut()
                    .expect("fixed summary array")
                    .push(json!({"stream":hex::encode(stream),"n":n,"receipt":receipt}));
            } else {
                state.deals[deal].receipts += 1;
            }
        }
        Ok(())
    }

    /// S5: every call here is the seller wallet's.
    fn close(state: &mut LocalState, deal: usize, body: &Value, now: u64) -> Result<(), String> {
        let reason = body["reason"]
            .as_u64()
            .filter(|reason| *reason <= 1)
            .ok_or("malformed")?;
        let address = state.books[state.deals[deal].book].address;
        let entry = &mut state.deals[deal];
        let stream = entry.stream;
        if !entry.ordered {
            return Err("no local stream".into());
        }
        let (event, refund, closing) = match entry.ends_at {
            None if reason == 1 || now > entry.last_activity.saturating_add(3600) => {
                let end = now.saturating_add(1200);
                entry.ends_at = Some(end);
                (None, None, Some(end))
            }
            Some(end) if now > end => {
                let event = (!entry.done).then_some(entry.handover_sent);
                entry.done = true;
                // S5: without a handover the buyer gets back at most its deal money.
                let refund = if entry.handover_sent {
                    entry.balance
                } else {
                    entry.balance.min(FUNDED)
                };
                entry.balance = 0;
                (event, Some(refund), None)
            }
            _ => return Err("local stream not expired".into()),
        };
        if let Some(end) = closing {
            state.event(
                stream,
                "tee.stream.closing",
                json!({"ends_at":end,"reason":reason}),
            );
        }
        if let Some(handover) = event {
            state.event(
                address,
                "tee.stream.ended",
                json!({"stream":hex::encode(stream),
                "seller_wallet":hex::encode(SELLER_WALLET),"handover":handover}),
            );
        }
        if let Some(refund) = refund {
            state.push(
                "refunds",
                json!({"buyer_wallet":hex::encode(BUYER_WALLET),"amount":refund}),
            );
        }
        Ok(())
    }
}

impl LocalChain {
    pub async fn block_time_ms(&self) -> Result<u64, String> {
        Ok(self.state.lock().unwrap_or_else(|e| e.into_inner()).now() * 1000)
    }
}

#[async_trait]
impl Chain for LocalChain {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        if wallet != WALLET_DATA {
            return Err("invalid local wallet fixture".into());
        }
        Ok(wallet_key())
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        loop {
            let changed = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .changed
                .clone();
            let notified = changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = state.view();
                // Events may still come in the current second: it is not complete yet.
                let later = state.events.iter().position(|e| e.block_time >= now);
                let events: Vec<Event> = match later {
                    Some(at) => state.events.drain(..at).collect(),
                    None => std::mem::take(&mut state.events),
                };
                // A read waits for a newer block or a new event (`TEE_Market.md`
                // §7: event delivery that needs no frequent polling).
                let (block, event) = state.last_read;
                if !events.is_empty() || now > block || state.event_id > event {
                    state.last_read = (now, state.event_id);
                    return Ok(ChainUpdate {
                        events,
                        block_time_ms: now * 1000,
                    });
                }
            }
            // The local chain's blocks are the seconds of its clock.
            let next_second = Duration::from_millis(1000 - host_ms() % 1000);
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(next_second) => {}
            }
        }
    }
    /// G8, X1: the local stream's native balance: `balance`, which its
    /// invoices pay from, and what its invoice keeps for the close (S3).
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let deal = state.deals.iter().find(|deal| deal.stream == stream)?;
        Some(u128::from(deal.balance) + tee_market_api::economics::invoice_keep())
    }
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.now();
        // P10: the deal's deployment and handover already on chain; the
        // event view has applied every earlier one.
        let account = hex::encode(&deal[32..]);
        let events = state
            .events
            .iter()
            .filter(|e| {
                e.source == deal && e.name == "tee.stream.handover"
                    || e.name == "tee.stream.deployed"
                        && e.source[..32] == deal[..32]
                        && e.data["terms"]
                            .as_str()
                            .is_some_and(|t| t.starts_with(&account))
            })
            .cloned()
            .collect();
        Ok(ChainUpdate {
            events,
            block_time_ms: now * 1000,
        })
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), crate::SendError> {
        self.wallet_public_key(wallet)
            .map_err(crate::SendError::Refused)?;
        let result = self.validate_call(nonce_ms, &call);
        // G11: the book refuses a `sell` that the wallet executed.
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let (Err(error), "sell", true) = (&result, call.method.as_str(), state.nonce == nonce_ms)
        {
            // `not_covered` (B1) or `bad_offer`.
            let status = if error.contains("funds") { 1007 } else { 1303 };
            state.event(
                SELLER_WALLET,
                "tee.call.failed",
                json!({"to":hex::encode(call.to),"nonce":nonce_ms,"status":status}),
            );
            return Ok(());
        }
        result.map_err(crate::SendError::Refused)
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| "malformed local fixture text".into())
}
fn number(value: &Value, key: &str) -> Result<u64, String> {
    value[key]
        .as_u64()
        .ok_or_else(|| "malformed local fixture number".into())
}
fn verify(miner: [u8; 32], bytes: &[u8], signature: &str) -> Result<(), String> {
    let signature = Signature::from_bytes(
        &decode_hex::<64>(signature).map_err(|_| "malformed local signature")?,
    );
    VerifyingKey::from_bytes(&miner)
        .map_err(|_| "invalid local miner key")?
        .verify_strict(&Sha256::digest(bytes), &signature)
        .map_err(|_| "invalid local miner signature".into())
}
fn atomic_json(path: &Path, value: &Value) -> Result<(), String> {
    let pending = path.with_extension("pending");
    std::fs::write(
        &pending,
        serde_json::to_vec(value).map_err(|_| "cannot encode local evidence")?,
    )
    .map_err(|_| "cannot write local evidence")?;
    std::fs::rename(pending, path).map_err(|_| "cannot publish local evidence".into())
}

/// Start the real seller runtime using only the opt-in local fixtures.
pub async fn run(arguments: Vec<String>) -> Result<(), String> {
    let mut state_dir = None;
    let mut listen = "127.0.0.1:8701".to_owned();
    let mut deals = None;
    let mut lag = 0;
    let mut top_up = 0;
    let mut any = false;
    let mut keep = false;
    let mut args = arguments.into_iter();
    if args.next().as_deref() != Some("--test-market") {
        return Err("invalid local test arguments".into());
    }
    while let Some(flag) = args.next() {
        // The load stand on a real CVM: buyers on another host reach the seller port.
        if flag == "--listen-any" {
            any = true;
            continue;
        }
        // The buyers' run of `bench/market_binaries.py` reads the kept receipts (market P11).
        if flag == "--keep-receipts" {
            keep = true;
            continue;
        }
        let value = args.next().ok_or("missing local test argument")?;
        match flag.as_str() {
            "--state-dir" if state_dir.is_none() => state_dir = Some(PathBuf::from(value)),
            "--listen" => listen = value,
            // The load stand: many deals in the books of the miner's models.
            "--deals" if deals.is_none() => {
                deals = Some(
                    value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=1024).contains(n))
                        .ok_or("invalid local deal count")?,
                )
            }
            // The load stand: the event view lags the chain by this many seconds.
            "--event-lag" => lag = value.parse().map_err(|_| "invalid local event lag")?,
            // The load stand: the buyer tops each deal up after this many closed requests.
            "--top-up" => top_up = value.parse().map_err(|_| "invalid local top-up")?,
            _ => return Err("invalid local test argument".into()),
        }
    }
    if listen != "127.0.0.1:8701" {
        return Err("local seller requires 127.0.0.1:8701".into());
    }
    if any {
        listen = "0.0.0.0:8701".to_owned();
    }
    let directory = state_dir.ok_or("missing local test state directory")?;
    let ready = directory.join("seller-ready.json");
    match std::fs::remove_file(&ready) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("cannot remove stale seller readiness".into()),
    }
    let miner_ready = std::fs::read(directory.join("miner-ready.json"))
        .map_err(|_| "miner readiness unavailable")?;
    let miner_ready = strict_json(&miner_ready).map_err(|_| "malformed miner readiness")?;
    // The miner publishes its profile document, its profile id and first model.
    let (Some(id), Some(first)) = (
        miner_ready["profile"].as_str(),
        miner_ready["model"].as_str(),
    ) else {
        return Err("unexpected local miner profile".into());
    };
    if !miner_ready["profile_document"]["profiles"][id]["models"][first].is_object()
        || STAND.set((id.into(), first.into())).is_err()
    {
        return Err("unexpected local miner profile".into());
    }
    let max_tokens = number(&miner_ready, "max_tokens")?;
    if !matches!(max_tokens, 16 | 64) {
        return Err("unexpected local miner token limit".into());
    }
    let miner = decode_hex::<32>(text(&miner_ready, "miner_pubkey")?)
        .map_err(|_| "invalid local miner identity")?;
    let socket = PathBuf::from(text(&miner_ready, "miner_socket")?);
    let evidence = directory.join("seller-summary.json");
    let mut models = vec![model().to_owned()];
    let chain = if let Some(deals) = deals {
        // The load miner publishes its models and profile; the seller uses both.
        let pairs = miner_ready["endpoint_pairs"].as_array();
        let limit = pairs.map_or(8, |_| deals);
        models = serde_json::from_value(miner_ready["models"].clone())
            .map_err(|_| "invalid local miner models")?;
        if models.first().map(String::as_str) != Some(model()) || models.len() > limit {
            return Err("invalid local miner models".into());
        }
        // The load miner's provider profiles, its own profile first.
        let providers: Vec<String> = serde_json::from_value(miner_ready["providers"].clone())
            .map_err(|_| "invalid local miner providers")?;
        if providers.first().map(String::as_str) != Some(profile()) || providers.len() > limit {
            return Err("invalid local miner providers".into());
        }
        let chain = Arc::new(if let Some(pairs) = pairs {
            if pairs.len() != deals {
                return Err("invalid local endpoint pairs".into());
            }
            let mut routes = Vec::with_capacity(deals);
            for pair in pairs {
                let provider = text(pair, "base_url")?;
                let model = text(pair, "model")?;
                if !providers.iter().any(|entry| entry == provider)
                    || !miner_ready["profile_document"]["profiles"][provider]["models"][model]
                        .is_object()
                {
                    return Err("invalid local endpoint pair".into());
                }
                let book = models
                    .iter()
                    .position(|entry| entry == model)
                    .ok_or("invalid local endpoint model")?;
                routes.push((book, provider.to_owned()));
            }
            LocalChain::construct(miner, None, None, &models, routes, true)
        } else {
            LocalChain::new_load(miner, &models, &providers, deals)
        });
        let (writer, path) = (chain.clone(), evidence.clone());
        tokio::spawn(async move {
            loop {
                let _ = atomic_json(&path, &writer.load_summary());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        chain
    } else {
        let chain = Arc::new(LocalChain::new(miner));
        chain
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evidence = Some(evidence.clone());
        atomic_json(&evidence, &chain.summary())?;
        chain
    };
    // M K1: the local books of the miner's models; no other model has one.
    let books: BTreeMap<[u8; 32], [u8; 64]> = models
        .iter()
        .enumerate()
        .map(|(j, model)| (Sha256::digest(model.as_bytes()).into(), book_address(j)))
        .collect();
    let book: crate::BookOf = Arc::new(move |model_hash: &[u8; 32]| books.get(model_hash).copied());
    // P1: the wallet key comes from the tool data, the miner key from its status.
    let seller = |tls_spki_sha256, wallet, miner| {
        Seller::new(
            Identities {
                wallet,
                wallet_address: SELLER_WALLET,
                miner,
                tls_spki_sha256,
                parameters: PARAMETERS,
                verifier: VERIFIER,
                book: book.clone(),
                releases: RELEASES,
                platform: PLATFORM.into(),
            },
            Fees {
                rent_per_day: 36,
                payout: PAYOUT_FEE.into(),
                invoice_report: 0,
                work: 0,
                deploy: 15,
            },
        )
    };
    chain.set_lag(lag);
    chain.set_top_up(top_up);
    if keep {
        chain.state.lock().unwrap_or_else(|e| e.into_inner()).record = true;
    }
    let runtime = Runtime::start(
        socket.clone(),
        chain.clone(),
        seller,
        Arc::new(LocalClock::default()),
    )
    .await?;
    let _ = chain.runtime.set(Arc::downgrade(&runtime));
    // The seller program's TLS key exists once its start has loaded its
    // state (P1); the local chain double then states its registration.
    let (tls, _) = TlsIdentity::load(socket).await?;
    let spki = tls.spki_sha256();
    let certificate = tls.certificate_der();
    chain.register(spki);
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|_| "local seller listen failed")?;
    let mut initialized = false;
    let total = deals.unwrap_or(1);
    for _ in 0..600 {
        // Ready once every deal of the local buyer has its handover (P16).
        if runtime.refresh().await.is_ok() && chain.handed_over() == total {
            initialized = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !initialized {
        return Err("local seller initialization did not complete".into());
    }
    let pairs = chain.load_summary();
    atomic_json(
        &ready,
        &json!({"local_not_tee":true,
        "certificate_der":hex::encode(certificate),"tls_spki_sha256":hex::encode(spki),
        "stream":hex::encode(STREAM),"n":1,"buyer_signature":buyer_signature(),
        "model":model(),"profile":profile(),"evidence_path":evidence,
        "deals":(0..total).map(|i| json!({"stream":hex::encode(deal_stream(i)),
            "model":pairs["deals"][i]["model"],"provider":pairs["deals"][i]["provider"],
            "buyer_signature":stream_signature(deal_stream(i))}))
            .collect::<Vec<_>>()}),
    )?;
    // The local miner never starts fresh; this local test does not restart.
    runtime.serve(listener).await?;
    Err("the local miner started fresh".into())
}
