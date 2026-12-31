//! The SDK facade: offer inspection, direct selection without substitution, manual funding
//! without implicit top-up, and their refusals.

use crate::{
    digest,
    sdk::{
        self, Client, Config, Error, Funding, Measured, OfferInfo, RecordedUsage, Request,
        Selection, Session, SessionState, Setup,
    },
    Event, Kept, Keys, Offer, Sent, View, Wallet,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_provider_api::prices::PriceList as _;
#[path = "../../sandbox-client/tests/block_manager/mod.rs"]
#[allow(dead_code)]
mod block_manager;
#[path = "../../tee-seller/tests/support/client_node.rs"]
mod client_node;
#[path = "../tests/support/active.rs"]
mod fixture;

use std::{
    path::Path,
    sync::{atomic::Ordering::SeqCst, Arc, LazyLock, Mutex},
};
use tee_market_api::{book_call_funding, economics, method, Decode as _, Encode as _, Rates};
use tee_seller::{k1, Fees};
use tokio::{sync::Notify, task::JoinHandle};

const MODEL: &str = "canonical";
const PARAMS: [u8; 64] = [0x31; 64];
const WALLET: [u8; 64] = [0x42; 64];
const TLS: [u8; 32] = [0x77; 32];
const NOW: u64 = 1_800_000_000;
const STREAM: [u8; 64] = [0x24; 64];
const BENCH: &str = "https://bench.example/v1";
/// G6: what an `order` and a `next` carry beside the money of the deal.
fn order_funding() -> u128 {
    book_call_funding(method::MARKET_ORDER)
}
fn next_funding() -> u128 {
    book_call_funding(method::MARKET_NEXT)
}

/// P2: the one row of `[input, cached, output]` up to `length`: both write prices are the input
/// price and no cache time is stated.
pub(crate) fn one_row([input, cached, output]: [u64; 3], length: u32) -> Rates {
    let text = Sha256::digest(LIST_TEXT).into();
    Rates::chat(text, &[(length, [input, cached, input, input, output])])
}

/// G12: the text of the price lists here.
pub(crate) const LIST_TEXT: &[u8] = br#"{"op":["/chat/completions"],"cache_s":[0,0]}"#;

/// G8, S3: what a deal with these prices pays for the Book's report of one request.
pub(crate) fn report(rates: &Rates) -> u128 {
    Fees::market().report(rates, 1, false)
}

#[test]
fn g8_a_deal_keeps_the_money_of_its_close_and_its_payout() {
    let rates = one_row([1_000_000; 3], 1);
    let mut money = crate::Money::new(rates.clone(), 50, &Fees::market());
    let keep = economics::invoice_keep();
    let cost = 1 + 1 + tee_market_api::PAYOUT_FEE + report(&rates);
    assert_eq!(money.cost(None), cost);
    money.balance = keep + cost - 1;
    assert!(money.free() < cost as i128);
    money.balance += 1;
    assert_eq!(money.free(), cost as i128);
    money.open.insert(1, cost);
    assert_eq!(money.free(), 0);
}

#[test]
fn g8_a_free_deal_is_topped_up_only_for_its_close_and_its_report() {
    let rates = one_row([0; 3], 1);
    let mut money = crate::Money::new(rates.clone(), 50, &Fees::market());
    // The deal pays for the Book's report, also of a request without a price.
    assert_eq!(money.cost(None), report(&rates));
    money.balance = economics::invoice_keep() + report(&rates);
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    assert_eq!(money.top_up(), None);
    money.balance -= 1;
    assert_eq!(money.top_up(), Some(1));
}

/// The input set that this test shares, row for row, with the seller's admission in tee-seller's
/// `mk07_seller_admission_matches_the_g8_oracle_on_the_shared_inputs`: the deal's prices, context
/// length and commission_bp, and the request's max_tokens.
fn shared_g8_inputs() -> Vec<([u64; 3], u64, u64, Option<u64>)> {
    let mut inputs = Vec::new();
    for prices in [
        [1_000_000, 250_000, 2_000_000],
        [3_000_001, 0, 1],
        [7, 7, 7],
    ] {
        for length in [100, 64] {
            for commission_bp in [0, 50, 10_000] {
                for max in [None, Some(0), Some(37), Some(length)] {
                    inputs.push((prices, length, commission_bp, max));
                }
            }
        }
    }
    inputs
}

/// G3 and G8, independently of the product: the reserve with the request's max_tokens, its
/// commission ceil(reserve × commission_bp / 10,000) and the payout funding of these fees (3); the
/// fees of these tests fund no invoice report.
fn g8_request_cost(prices: [u64; 3], length: u64, commission_bp: u64, max: Option<u64>) -> u128 {
    let (l, input, output) = (
        u128::from(length),
        u128::from(prices[0]),
        u128::from(prices[2]),
    );
    let numerator = match max {
        None => l * input.max(output),
        Some(m) => l * input + u128::from(m) * output.saturating_sub(input),
    };
    let reserve = numerator.div_ceil(1_000_000);
    assert!(reserve > 0, "every shared row has a positive reserve");
    reserve + (reserve * u128::from(commission_bp)).div_ceil(10_000) + 3
}

/// MK-07, G8 and C10: on the shared input set, with the seller fixture's fees, the buyer client
/// counts each request at its G3/G8 cost, and a Stream balance of the invoice keep plus exactly
/// that cost is free money that covers it, while one unit less does not, as the seller admits.
#[test]
fn mk07_the_buyer_c10_count_matches_the_g8_oracle_on_the_shared_inputs() {
    let fees = Fees {
        rent_per_day: 0,
        payout: 3,
        invoice_report: 0,
        work: 0,
        deploy: 0,
    };
    let keep = economics::invoice_keep();
    for (prices, length, commission_bp, max) in shared_g8_inputs() {
        let expected = g8_request_cost(prices, length, commission_bp, max);
        let case = format!("{prices:?} L={length} bp={commission_bp} max_tokens={max:?}");
        let rates = one_row(prices, u32::try_from(length).unwrap());
        let mut money = crate::Money::new(rates, commission_bp, &fees);
        let cost = money.cost(max.map(|m| u32::try_from(m).unwrap()));
        assert_eq!(cost, expected, "{case}");
        money.balance = keep + expected;
        assert_eq!(money.free(), expected as i128, "{case}");
        money.balance -= 1;
        assert!(money.free() < cost as i128, "{case}");
    }
}

#[test]
fn deal_request_number_replacement_syncs_its_directory() {
    let disk = tempfile::tempdir().unwrap();
    let mut kept = Kept {
        keys: Keys::fresh(),
        session: "persist-number".into(),
        model: MODEL.into(),
        stream: Some(STREAM),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    crate::RECORD_DIRECTORY_SYNCS.with(|calls| calls.set(0));
    assert_eq!(kept.number(disk.path()), 1);
    assert_eq!(Kept::read(disk.path())[0].next, 2);
    assert_eq!(crate::RECORD_DIRECTORY_SYNCS.with(|calls| calls.get()), 1);
}

fn packages() -> k1::PackageIds {
    k1::PackageIds::fresh([7; 352])
}

fn book() -> [u8; 64] {
    k1::book(&packages(), &[8; 32], MODEL, 0)
}

type Sends = Vec<([u8; 64], String, Vec<u8>, u128)>;

/// A native transport that records every send and serves the events pushed to it.
#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Event>>,
    /// The pace that the client asked for last.
    waiting: std::sync::atomic::AtomicBool,
    sends: Mutex<Sends>,
    sent: Notify,
    order_fuels: Mutex<Vec<u128>>,
    balance: Mutex<Option<u128>>,
    /// The accounts whose balance was read.
    balances_of: Mutex<Vec<[u8; 64]>>,
    hold_balance: std::sync::atomic::AtomicBool,
    balance_started: Notify,
    release_balance: Notify,
    /// A send that never returns, as at a crash before it went out.
    hold: std::sync::atomic::AtomicBool,
    /// The sends that `hold` keeps.
    held: std::sync::atomic::AtomicUsize,
    delayed_nonce: Mutex<Option<u64>>,
    /// The nonces whose message never ran and never can.
    unconsumed: Mutex<std::collections::BTreeSet<u64>>,
    release_send: Notify,
    followed: Mutex<Vec<[u8; 64]>>,
    scoped: bool,
    initial_empty: std::sync::atomic::AtomicBool,
    unavailable: std::sync::atomic::AtomicBool,
    opening: Mutex<Option<([u8; 32], Vec<u8>)>>,
    book_state: Mutex<Option<Vec<u8>>>,
    /// S5: the time in the seller's last empty bill to `observed_stream`. The account of a deal is
    /// read only with it, and shows another time.
    heard: Mutex<Option<u64>>,
    /// S5: the deal has ended.
    done: std::sync::atomic::AtomicBool,
    account_reads: std::sync::atomic::AtomicUsize,
    hold_account: std::sync::atomic::AtomicBool,
    account_started: Notify,
    release_account: Notify,
    event_reads: std::sync::atomic::AtomicUsize,
    /// The network through which each recorded send goes out as the client's own message.
    network: Mutex<Option<Arc<tee_seller::network::NetworkChain>>>,
    /// Each send fails before it gets a nonce.
    refuses: std::sync::atomic::AtomicBool,
    /// The network no longer serves the first events of a Book.
    unserved: std::sync::atomic::AtomicBool,
    /// What the read of another account's balance answers; `Ok(None)` without it.
    boosts: Mutex<Option<Result<(u128, u128), String>>>,
    /// The balance of the buyer wallet, if a read of it shows one.
    wallet: Mutex<Option<u128>>,
    /// The reads so far, the first one without an answer and how many of them there are.
    asked: std::sync::atomic::AtomicUsize,
    silent: Mutex<(usize, usize)>,
}

impl Recorder {
    /// Counts a read; whether it gets no answer.
    fn unanswered(&self) -> bool {
        let asked = self.asked.fetch_add(1, SeqCst) + 1;
        let (at, count) = *self.silent.lock().unwrap();
        (at..at + count).contains(&asked)
    }
    fn push(&self, source: [u8; 64], name: &str, data: Value) {
        let mut events = self.events.lock().unwrap();
        let id = events.len().to_le_bytes().to_vec();
        events.push(Event {
            chain_order: String::new(),
            id,
            source,
            name: name.into(),
            data,
            block_time: NOW,
        });
    }
    fn sends(&self) -> Sends {
        self.sends.lock().unwrap().clone()
    }
    /// Waits for the send number `count`.
    async fn sent(&self, count: usize) -> Sends {
        loop {
            let sent = self.sent.notified();
            if self.sends.lock().unwrap().len() >= count {
                return self.sends();
            }
            sent.await;
        }
    }
    async fn submit(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        if self.refuses.load(SeqCst) {
            return Sent::Refused;
        }
        if self.hold.load(std::sync::atomic::Ordering::SeqCst) {
            self.held.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending::<()>().await;
        }
        let nonce = {
            let mut sends = self.sends.lock().unwrap();
            let nonce = sends.len() as u64 + 1;
            if !allocated(nonce) {
                return Sent::Refused;
            }
            sends.push((to, method.into(), fields.clone(), value));
            nonce
        };
        self.sent.notify_waiters();
        let network = self.network.lock().unwrap().clone();
        if let Some(network) = network {
            let method = tee_seller::method_id(method);
            let fuel = tee_market_api::message_fuel(method, &fields);
            let body = tee_seller::send_body(&to, method, value, fuel, &fields);
            let seed = hex::encode([7; 32]);
            let sent = network.send(seed.as_bytes(), nonce, &body[4..]).await;
            if let Err(tee_seller::SendError::Refused(_)) = sent {
                return Sent::Refused;
            }
        }
        if *self.delayed_nonce.lock().unwrap() == Some(nonce) {
            self.release_send.notified().await;
        }
        Sent::Unknown(Some(nonce))
    }
}

#[async_trait::async_trait]
impl Wallet for Recorder {
    async fn deploy(&self) {}
    async fn shortfall(&self, value: u128) -> Option<(u128, u128)> {
        if self.unanswered() {
            return None;
        }
        let balance = (*self.wallet.lock().unwrap())?;
        (balance < value).then_some((value, balance))
    }
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.submit(to, method, fields, value, &mut |_| true).await
    }
    async fn send_order(
        &self,
        book: [u8; 64],
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        reserved: Option<u64>,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        assert!(reserved.is_none());
        self.order_fuels.lock().unwrap().push(fuel);
        Some(
            self.submit(book, "market.order", fields, value, allocated)
                .await,
        )
    }
    async fn send_allocated(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        self.submit(to, method, fields, value, allocated).await
    }
    fn allocates(&self) -> bool {
        true
    }
    async fn active_funds(&self, _account: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        self.boosts.lock().unwrap().clone().transpose()
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.balances_of.lock().unwrap().push(account);
        if self
            .hold_balance
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.balance_started.notify_one();
            self.release_balance.notified().await;
        }
        if self.unanswered() {
            return None;
        }
        *self.balance.lock().unwrap()
    }
    /// Each read is a new block, with the events pushed so far.
    async fn events(&self) -> (Vec<Event>, u64) {
        self.event_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::task::yield_now().await;
        if self.unanswered()
            || self.unavailable.load(std::sync::atomic::Ordering::SeqCst)
            || self
                .initial_empty
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return (Vec::new(), 0);
        }
        let follows = self.followed.lock().unwrap();
        let mut events = self.events.lock().unwrap().clone();
        events.extend(self.heard.lock().unwrap().map(|at| Event {
            chain_order: String::new(),
            id: [&b"heard"[..], &at.to_le_bytes()].concat(),
            source: observed_stream(),
            name: "tee.stream.empty_invoice".into(),
            data: json!({"last_activity":at}),
            block_time: at,
        }));
        // As the network's view: with a Book come the registrations of its offers' sellers.
        let sells = |wallet: &[u8; 64]| {
            events.iter().any(|event| {
                event.name == "tee.offer.stored"
                    && follows.contains(&event.source)
                    && event.data["seller_wallet"] == hex::encode(wallet)
            })
        };
        let events = events
            .iter()
            .filter(|event| {
                !self.scoped
                    || follows.contains(&event.source)
                    || event.name == "tee.registration_v2" && sells(&event.source)
            })
            .cloned()
            .collect();
        (events, NOW)
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        let view = self.events().await;
        (view.1 != 0).then_some(view)
    }
    fn unserved(&self, _: [u8; 64]) -> bool {
        self.unserved.load(SeqCst)
    }
    fn waiting_for_effect(&self, waiting: bool) {
        self.waiting.store(waiting, SeqCst);
    }
    fn follow(&self, account: [u8; 64]) {
        let mut follows = self.followed.lock().unwrap();
        if !follows.contains(&account) {
            follows.push(account);
        }
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.account_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self
            .hold_account
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.account_started.notify_one();
            self.release_account.notified().await;
        }
        if self.unanswered() {
            return None;
        }
        if account == book() {
            return self.book_state.lock().unwrap().clone();
        }
        let heard = (*self.heard.lock().unwrap())?;
        let mut state = stream_state(stream_terms(&offer(2, 2_000_000, NOW - 10)), heard);
        state.done = self.done.load(std::sync::atomic::Ordering::SeqCst);
        Some([&[tee_market_api::ROLE_STREAM][..], &state.to_bytes()].concat())
    }
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        if self.unanswered() {
            return None;
        }
        self.opening.lock().unwrap().clone()
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    async fn not_consumed(&self, nonce: u64, _: [u8; 64]) -> bool {
        self.unconsumed.lock().unwrap().contains(&nonce)
    }
}

/// W1, P19: a custom Wallet that implements only `send` and reports no nonce.
struct Plain(Arc<Recorder>);

#[async_trait::async_trait]
impl Wallet for Plain {
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        match self.0.send(to, method, fields, value).await {
            Sent::Refused => Sent::Refused,
            Sent::Unknown(_) => Sent::Unknown(None),
        }
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.0.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.0.events().await
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        self.0.event_view().await
    }
    fn follow(&self, account: [u8; 64]) {
        self.0.follow(account)
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.0.account_data(account).await
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.0.initialized_stream(book, stream, counter).await
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
}

/// The parameters and the offers of sellers 1 (cheap) and 2 (expensive).
fn chain() -> (Arc<Recorder>, Offer, Offer) {
    let chain = Arc::new(Recorder::default());
    let tuning = json!({"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    chain.push(
        PARAMS,
        "tee.params.market",
        json!({"market":{"commission_bp":50}}),
    );
    chain.push(PARAMS, "tee.params.tuning", json!({ "tuning": tuning }));
    let cheap = offer(1, 1_000, NOW - 10);
    let dear = offer(2, 2_000_000, NOW - 10);
    for offer in [&cheap, &dear] {
        store(&chain, offer);
    }
    (chain, cheap, dear)
}

fn offer(seller: u8, output_price: u64, signed_at: u64) -> Offer {
    Offer {
        seller_wallet: [seller; 64],
        miner_pubkey: SigningKey::from_bytes(&[seller; 32])
            .verifying_key()
            .to_bytes(),
        tls_spki_sha256: SELLER.1,
        rates: one_row([1_000_000, 250_000, output_price], 4096),
        provider: BENCH.into(),
        text: LIST_TEXT.to_vec(),
        ordered: 0,
        signed_at,
        expires_at: NOW + 290,
        protected: None,
    }
}

fn report_rows(list: &tee_market_api::InvoiceList) -> String {
    hex::encode(&list.to_bytes()[2..])
}

fn store(chain: &Recorder, offer: &Offer) {
    store_in(chain, &book(), offer)
}

fn store_in(chain: &Recorder, book: &[u8; 64], offer: &Offer) {
    let registration = json!({"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(offer.tls_spki_sha256),"expires_at":NOW + 1000});
    chain.push(offer.seller_wallet, "tee.registration_v2", registration);
    let rates = offer.rates.to_bytes();
    let stored = json!({"seller_wallet":hex::encode(offer.seller_wallet),
        "miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(offer.tls_spki_sha256),
        "rates_sha256":hex::encode(Sha256::digest(&rates)),"provider":hex::encode(digest(&offer.provider)),
        "list":hex::encode([rates,offer.text.clone()].concat()),
        "signed_at":offer.signed_at,"expires_at":offer.expires_at,
        "endpoint":offer.provider,"slots":3});
    chain.push(*book, "tee.offer.stored", stored);
}

async fn client(chain: &Arc<Recorder>, disk: &Path) -> Client {
    start(chain.clone(), disk).await
}

async fn start(wallet: Arc<dyn Wallet>, disk: &Path) -> Client {
    let fees = Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: Fees::market().invoice_report,
        work: 4,
        deploy: 11,
    };
    let setup = Setup {
        address: WALLET,
        parameters: PARAMS,
        packages: packages(),
        gosh: [8; 32],
        fees,
        disk: disk.into(),
    };
    Client::start(wallet, setup).await
}

async fn info(client: &Client, seller: u8) -> OfferInfo {
    let offers = client.offers(MODEL).await.offers;
    offers
        .into_iter()
        .find(|offer| offer.seller_wallet == [seller; 64])
        .unwrap()
}

/// B4, G8: one fully funded request, and at least a million tokens at the highest price, at the
/// opening terms (closing 1200 s, idle 3600 s, commission 50 bp).
fn minimum(offer: &Offer) -> u128 {
    let worst = crate::reserve(&offer.rates, None).max(offer.rates.reserve(None).unwrap());
    funding(worst) + economics::deal_network_fee_for_rates(&offer.rates) + report(&offer.rates)
}

/// G8: the funding of one request that costs `worst`.
fn funding(worst: u128) -> u128 {
    worst + economics::commission_for(worst, 50) + economics::request_payout_funding(worst)
}

/// B4: the seller wallet and the expected rates of the `order` fields.
fn ordered(fields: &[u8]) -> ([u8; 64], Rates) {
    let (seller, rest) = fields.split_at(64);
    let rates = Rates::from_bytes(&rest[4 + 32 + 32 + 32..]).unwrap();
    (seller.try_into().unwrap(), rates)
}

/// The C9 purchase modes (direct selection, manual funding) of explicit purchases.
const AA: Option<(bool, bool)> = Some((false, false));
const DA: Option<(bool, bool)> = Some((true, false));
const AM: Option<(bool, bool)> = Some((false, true));
const DM: Option<(bool, bool)> = Some((true, true));

/// The TLS identity of the seller programs here and its key hash.
static SELLER: LazyLock<(tokio_rustls::TlsAcceptor, [u8; 32])> = LazyLock::new(|| {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.key_pair.serialize_der().into());
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(ring)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    let spki = Sha256::digest(made.key_pair.public_key_der()).into();
    (Arc::new(tls).into(), spki)
});

/// The address of a seller that reads a part of each request and breaks its connection: the request has an
/// unknown outcome.
fn breaking_seller() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let at = listener.local_addr().unwrap().to_string();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let mut tls = SELLER.0.accept(tcp).await.unwrap();
            let read = tokio::io::AsyncReadExt::read(&mut tls, &mut [0; 64]).await;
            assert_ne!(read.unwrap(), 0);
        }
    });
    at
}

/// An open deal of the session `session` with `offer` and the purchase mode `purchase` (none for
/// a C7 session), funded once, whose seller does not answer.
fn deal(
    client: &Client,
    chain: &Recorder,
    disk: &Path,
    session: &str,
    purchase: Option<(bool, bool)>,
    offer: &Offer,
) {
    let buyer = client.buyer();
    let keys = Keys::fresh();
    let terms = terms(&keys, offer);
    let kept = Kept {
        keys,
        session: session.into(),
        model: MODEL.into(),
        stream: Some(STREAM),
        next: 1,
        purchase,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let key = (kept.session.clone(), kept.model.clone());
    let open = buyer.open(terms, offer.rates.clone(), book(), kept);
    *open.at.lock().unwrap() = breaking_seller();
    buyer.sessions.lock().unwrap().insert(key, open);
    chain.push(STREAM, "tee.stream.funded", json!({}));
    chain.push(STREAM, "tee.stream.handover", json!({}));
}

/// The compact terms of the deal on `STREAM` of `offer` with `keys`.
fn terms(keys: &Keys, offer: &Offer) -> Vec<u8> {
    let mut terms = STREAM.to_vec();
    terms.extend(offer.seller_wallet);
    terms.extend(WALLET);
    terms.extend(keys.sign.verifying_key().to_bytes());
    terms.extend(keys.box_public);
    terms.extend(offer.miner_pubkey);
    terms.extend(offer.tls_spki_sha256);
    for value in [50u64, 1] {
        terms.extend(value.to_be_bytes());
    }
    terms.extend(1u128.to_be_bytes());
    terms.push(32);
    terms.extend(digest(&offer.provider));
    terms
}

/// C9: the record keeps an explicit purchase's mode; a C7 session's record has no such field.
#[test]
fn sdk_the_deal_record_keeps_the_purchase_mode() {
    for purchase in [None, AA, DA, AM, DM] {
        let disk = tempfile::tempdir().unwrap();
        let kept = Kept {
            keys: Keys::fresh(),
            session: "dm00".into(),
            model: MODEL.into(),
            stream: Some(STREAM),
            next: 3,
            purchase,
            exposure: Default::default(),
            topped: None,
        };
        kept.write(disk.path());
        let stored: Value =
            serde_json::from_slice(&std::fs::read(kept.file(disk.path())).unwrap()).unwrap();
        assert_eq!(stored.get("purchase").is_some(), purchase.is_some());
        let read = Kept::read(disk.path());
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].purchase, purchase);
        assert_eq!(read[0].session, "dm00");
    }
}

/// The offers of the canonical Book with their terms and remaining slots; reading buys nothing.
#[tokio::test]
async fn sdk_offers_show_the_verified_offers_and_buy_nothing() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let client = client(&chain, disk.path()).await;
    let offers = client.offers(MODEL).await;
    assert_eq!(offers.at, NOW);
    assert_eq!(offers.offers.len(), 2);
    for offer in [&cheap, &dear] {
        let shown = info(&client, offer.seller_wallet[0]).await;
        assert_eq!(shown.model, MODEL);
        assert_eq!(shown.provider, BENCH);
        assert_eq!(shown.rates, offer.rates);
        assert_eq!(shown.rates.context_length(), 4096);
        assert_eq!(shown.expires_at, offer.expires_at);
        assert_eq!(shown.slots, 3);
        assert!(!shown.protected);
    }
    assert!(chain.sends().is_empty());
}

/// K1: a model name longer than the field of the Book is bought in the Book of its first 128 bytes.
#[tokio::test]
async fn k1_a_longer_model_name_is_bought_in_the_book_of_its_first_128_bytes() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, _) = chain();
    let name = "m".repeat(128);
    let book = k1::book(&packages(), &[8; 32], &name, 0);
    store_in(&chain, &book, &cheap);
    let client = Arc::new(client(&chain, disk.path()).await);
    let whole = format!("{name}-2026");
    let offers = client.offers(&whole).await.offers;
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].model, name);
    let selected = Selection::Direct(Box::new(offers[0].clone()));
    let buyer = client.clone();
    let buying = tokio::spawn(async move { buyer.buy(&whole, selected, Funding::Auto).await });
    let sends = chain.sent(1).await;
    buying.abort();
    let _ = buying.await;
    assert_eq!((sends[0].0, sends[0].1.as_str()), (book, "market.order"));
}

/// Direct selection orders exactly the selected offer with its terms, even when another
/// eligible offer is cheaper; automatic funding keeps the C2 deal money.
#[tokio::test]
async fn sdk_direct_selection_orders_exactly_the_selected_offer() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let buying = {
        let client = client.clone();
        tokio::spawn(async move {
            let direct = Selection::Direct(Box::new(selected));
            client.buy(MODEL, direct, Funding::Auto).await
        })
    };
    let sends = chain.sent(1).await;
    buying.abort();
    let _ = buying.await;
    let (to, method, fields, value) = &sends[0];
    assert_eq!((*to, method.as_str()), (book(), "market.order"));
    assert_eq!(ordered(fields), ([2; 64], dear.rates.clone()));
    // The signed order names the provider of the offer by its hash, after the hash's length.
    assert_eq!(fields[68..100], digest(&dear.provider));
    let native = economics::deal_network_fee_for_rates(&dear.rates);
    let principal = dear.rates.reserve(None).unwrap();
    let report = report(&dear.rates);
    assert_eq!(
        *value,
        native + funding(principal) + report + order_funding()
    );
}

/// C11: a Book whose first events the network no longer serves is unavailable, not a Book without
/// offers, and nothing is ordered from it.
#[tokio::test]
async fn sdk_an_unserved_book_is_unavailable_and_not_empty() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, ..) = chain();
    let client = client(&chain, disk.path()).await;
    let listed = client.offers(MODEL).await;
    assert!(listed.available && !listed.offers.is_empty());
    chain.unserved.store(true, SeqCst);
    let listed = client.offers(MODEL).await;
    assert!(!listed.available && listed.offers.is_empty());
    let refused = client.buy(MODEL, Selection::Auto, Funding::Auto).await;
    assert_eq!(refused.err(), Some(Error::Transport));
    assert!(chain.sends().is_empty());
}

/// Direct selection substitutes nothing: a changed, a withdrawn or an unknown offer is refused
/// with no order, although another eligible offer remains.
#[tokio::test]
async fn sdk_direct_selection_refuses_an_unavailable_offer_without_substitution() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, _) = chain();
    let client = client(&chain, disk.path()).await;
    let selected = info(&client, 2).await;
    // B2: a new version of the same offer with another price.
    let changed = offer(2, 3_000_000, NOW - 5);
    store(&chain, &changed);
    client.offers(MODEL).await;
    let direct = Selection::Direct(Box::new(selected.clone()));
    let refused = client.buy(MODEL, direct, Funding::Auto).await;
    assert_eq!(refused.err(), Some(Error::Unavailable));
    // B3: the offer of seller 1 is withdrawn.
    let withdrawn = info(&client, 1).await;
    chain.push(
        book(),
        "tee.offer.deleted",
        json!({"seller_wallet":hex::encode(cheap.seller_wallet),
            "provider":hex::encode(digest(&cheap.provider)),"signed_at":cheap.signed_at}),
    );
    client.offers(MODEL).await;
    let direct = Selection::Direct(Box::new(withdrawn));
    let refused = client
        .buy(MODEL, direct, Funding::Manual(u128::MAX - order_funding()))
        .await;
    assert_eq!(refused.err(), Some(Error::Unavailable));
    // An offer of another model is no offer of this one, also when the application names that
    // model in the offer it read and the other model's Book has an equal offer of that seller.
    let other_book = k1::book(&packages(), &[8; 32], "other", 0);
    store_in(&chain, &other_book, &offer(2, 2_000_000, NOW - 10));
    let refused = client
        .buy(
            "other",
            Selection::Direct(Box::new(selected.clone())),
            Funding::Auto,
        )
        .await;
    assert_eq!(refused.err(), Some(Error::Invalid));
    let mut other = selected;
    other.model = "other".into();
    let refused = client
        .buy("other", Selection::Direct(Box::new(other)), Funding::Auto)
        .await;
    assert_eq!(refused.err(), Some(Error::Invalid));
    assert!(chain.sends().is_empty());
}

/// Manual funding orders with the caller's exact deal money and the Book's tariff.
/// An amount below the opening requirement for one invoice refuses before ordering.
#[tokio::test]
async fn sdk_manual_funding_orders_exactly_its_amount() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let low = minimum(&dear) - 1;
    let direct = Selection::Direct(Box::new(selected.clone()));
    let refused = client.buy(MODEL, direct, Funding::Manual(low)).await;
    assert_eq!(
        refused.err(),
        Some(Error::Insufficient {
            minimum: minimum(&dear)
        })
    );
    let refused = client.buy(MODEL, Selection::Auto, Funding::Manual(0)).await;
    assert_eq!(refused.err(), Some(Error::Invalid));
    assert!(chain.sends().is_empty());
    let amount = minimum(&dear).max(minimum(&cheap)) + 7;
    let buying = {
        let client = client.clone();
        tokio::spawn(async move {
            let funding = Funding::Manual(amount);
            client.buy(MODEL, Selection::Auto, funding).await
        })
    };
    let sends = chain.sent(1).await;
    buying.abort();
    let _ = buying.await;
    assert_eq!(sends.len(), 1);
    let (to, method, _, value) = &sends[0];
    assert_eq!((*to, method.as_str()), (book(), "market.order"));
    assert_eq!(*value, amount + order_funding());
}

/// C10: a manually funded deal gets no automatic `next`, while an automatically funded deal
/// with the same balance does.
#[tokio::test]
async fn sdk_a_manually_funded_deal_gets_no_automatic_top_up() {
    for (session, purchase, top_up) in [("am01", AM, false), ("aa01", AA, true)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
        let client = client(&chain, disk.path()).await;
        deal(&client, &chain, disk.path(), session, purchase, &dear);
        let buyer = client.buyer();
        let open = buyer.deal(session, MODEL).unwrap();
        let view = View {
            events: chain.events.lock().unwrap().clone(),
            now: NOW,
        };
        buyer.duties(&open, &view).await;
        // The background duties may send the same top-up first; never more than one.
        let nexts = chain.sends();
        let nexts: Vec<_> = nexts.iter().filter(|s| s.1 == "market.next").collect();
        assert_eq!(nexts.len(), usize::from(top_up), "{session}");
    }
}

/// G11, C9, C10, W1: the reservation of an automatic `next` is on the deal's record before its
/// send. After a crash, a restart sends a reservation without an allocated nonce, which never went
/// out, and sends no other `next` for a reservation with its nonce (no blind retry).
#[tokio::test]
async fn sdk_a_top_up_reservation_is_resent_only_without_its_nonce() {
    use std::sync::atomic::Ordering::SeqCst;
    for allocated in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
        chain.hold.store(!allocated, SeqCst);
        *chain.delayed_nonce.lock().unwrap() = allocated.then_some(1);
        let client = client(&chain, disk.path()).await;
        deal(&client, &chain, disk.path(), "aa02", AA, &dear);
        let view = || View {
            events: chain.events.lock().unwrap().clone(),
            now: NOW,
        };
        let duties = {
            let (buyer, view) = (client.buyer().clone(), view());
            let open = buyer.deal("aa02", MODEL).unwrap();
            tokio::spawn(async move { buyer.duties(&open, &view).await })
        };
        within(async {
            while if allocated {
                chain.sends().is_empty()
            } else {
                chain.held.load(SeqCst) == 0
            } {
                tokio::task::yield_now().await;
            }
        })
        .await;
        // The crash: the process stops before any cancellation destructor runs.
        duties.abort();
        client.shutdown();
        let records = Kept::read(disk.path());
        assert_eq!(records[0].topped, Some((1, allocated.then_some(1))));
        chain.hold.store(false, SeqCst);
        *chain.delayed_nonce.lock().unwrap() = None;
        let restarted = self::client(&chain, disk.path()).await;
        let buyer = restarted.buyer();
        let open = buyer.open(
            terms(&records[0].keys, &dear),
            dear.rates.clone(),
            book(),
            records[0].clone(),
        );
        let key = ("aa02".to_string(), MODEL.to_string());
        buyer.sessions.lock().unwrap().insert(key, open.clone());
        buyer.duties(&open, &view()).await;
        let nexts = chain.sends();
        let nexts = nexts.iter().filter(|s| s.1 == "market.next").count();
        assert_eq!(nexts, 1, "allocated: {allocated}");
    }
}

/// Manual funding: one `next` of exactly the amount and the tariff; another waits for its
/// outcome; a session that is not manually funded or is closing is refused.
#[tokio::test]
async fn sdk_fund_sends_exactly_its_amount_once() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "dm02", DM, &dear);
    let session = client.session("dm02", MODEL).unwrap();
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, 1234).await })
    };
    let sends = chain.sent(1).await;
    assert_eq!(sends.len(), 1);
    let (to, method, fields, value) = &sends[0];
    assert_eq!((*to, method.as_str()), (book(), "market.next"));
    assert_eq!(fields.as_slice(), STREAM.as_slice());
    assert_eq!(*value, 1234 + next_funding());
    assert_eq!(client.fund(&session, 1).await, Err(Error::Pending));
    assert_eq!(client.fund(&session, 0).await, Err(Error::Invalid));
    // G11, C9: the pending `next` is on the deal's record, so a restart still waits for its
    // outcome: the client that the record opens refuses another `next`.
    let records = Kept::read(disk.path());
    assert_eq!(records[0].topped, Some((1, Some(1))));
    let restarted = Arc::new(self::client(&chain, disk.path()).await);
    let open = restarted.buyer().open(
        terms(&records[0].keys, &dear),
        dear.rates.clone(),
        book(),
        records[0].clone(),
    );
    let key = ("dm02".to_owned(), MODEL.to_owned());
    restarted.buyer().sessions.lock().unwrap().insert(key, open);
    let again = restarted.session("dm02", MODEL).unwrap();
    assert_eq!(restarted.fund(&again, 99).await, Err(Error::Pending));
    assert_eq!(chain.sends().len(), 1);
    chain.push(STREAM, "tee.stream.funded", json!({}));
    assert_eq!(funding.await.unwrap(), Ok(()));
    assert_eq!(chain.sends().len(), 1);

    // An automatically funded session takes no manual `next`.
    deal(&client, &chain, disk.path(), "da03", DA, &dear);
    let auto = client.session("da03", MODEL).unwrap();
    assert_eq!(client.fund(&auto, 1234).await, Err(Error::Invalid));

    // A closing deal takes none either.
    chain.push(
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW + 10}),
    );
    assert_eq!(client.fund(&session, 1234).await, Err(Error::Closed));
    assert_eq!(chain.sends().len(), 1);
}

/// A directly selected or manually funded session whose seller does not answer reports it and
/// orders nothing else; an automatic session moves to another offer (C4).
#[tokio::test]
async fn sdk_a_fixed_session_moves_to_no_other_offer() {
    for (session, purchase) in [("da04", DA), ("am04", AM), ("dm04", DM)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let client = Arc::new(client(&chain, disk.path()).await);
        deal(&client, &chain, disk.path(), session, purchase, &dear);
        let handle = client.session(session, MODEL).unwrap();
        let calling = {
            let client = client.clone();
            tokio::spawn(async move {
                let body = json!({"model": MODEL, "messages": []});
                client.chat(body, Some(&handle)).await.err()
            })
        };
        // A move would close the deal and order from the other offer.
        tokio::select! {
            answer = calling => {
                // The request went out with its number and has no outcome.
                let request = Request { stream: STREAM, n: 1 };
                assert_eq!(answer.unwrap(), Some(Error::NoAnswer(Some(request))), "{session}");
            }
            sends = chain.sent(1) => panic!("{session} sent {:?}", sends[0].1),
        }
        assert!(chain.sends().is_empty(), "{session}");
    }
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "aa04", AA, &dear);
    let handle = client.session("aa04", MODEL).unwrap();
    let calling = {
        let client = client.clone();
        tokio::spawn(async move {
            let body = json!({"model": MODEL, "messages": []});
            client.chat(body, Some(&handle)).await.err()
        })
    };
    // C4: the move closes the old deal and orders from the other offer.
    let sends = chain.sent(2).await;
    calling.abort();
    let _ = calling.await;
    assert!(sends.iter().any(|s| s.1 == "market.order"));
}

/// C0, C7: a handle refuses a conflicting session or model, and a closed handle is unknown.
#[tokio::test]
async fn sdk_a_closed_handle_is_unknown() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "dm05", DM, &dear);
    let handle = client.session("dm05", MODEL).unwrap();
    let conflict = json!({"model": MODEL, "messages": [], "session_id": "other"});
    let answer = client.chat(conflict, Some(&handle)).await;
    assert_eq!(answer.err(), Some(Error::Invalid));
    let model = json!({"model": "other", "messages": []});
    assert_eq!(
        client.chat(model, Some(&handle)).await.err(),
        Some(Error::Invalid)
    );
    assert_eq!(client.close(&handle), Ok(()));
    let body = json!({"model": MODEL, "messages": []});
    let answer = client.chat(body, Some(&handle)).await;
    assert_eq!(answer.err(), Some(Error::UnknownSession));
    assert_eq!(client.close(&handle), Err(Error::UnknownSession));
    assert!(client.session("dm05", MODEL).is_none());
    // A later C7 session under the same identity is not the closed purchase's.
    let lazy = observed_deal(&client, disk.path(), "dm05", &dear, None);
    let body = json!({"model": MODEL, "messages": []});
    let answer = client.chat(body, Some(&handle)).await;
    assert_eq!(answer.err(), Some(Error::UnknownSession));
    assert_eq!(client.close(&handle), Err(Error::UnknownSession));
    assert!(client.buyer().deal("dm05", MODEL).is_some());
    assert!(chain.sends().iter().all(|s| s.1 != "market.order"));

    publish_deployment(&chain, &lazy.terms, &lazy.rates);
    chain.push(
        lazy.deal.stream,
        "tee.stream.handover",
        signed_handover(lazy.deal.stream, &lazy.deal.keys, 2),
    );
    client.shutdown();
    let restarted = self::client(&chain, disk.path()).await;
    assert_eq!(
        restarted.buyer().deal("dm05", MODEL).unwrap().deal.stream,
        lazy.deal.stream
    );
    assert_eq!(restarted.close(&handle), Err(Error::UnknownSession));
}

/// C0, C7: any session id, also one that starts with `purchase:`, keeps the default path:
/// the call orders under C4/C1/C2.
#[tokio::test]
async fn sdk_any_lazy_session_id_keeps_the_default_path() {
    for session in ["purchase:dm:app", "purchase-dm:app"] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        let client = client(&chain, disk.path()).await;
        let buyer = client.buyer().clone();
        let calling = tokio::spawn(async move {
            let body = json!({"model": MODEL, "messages": [], "session_id": session});
            matches!(buyer.chat(body, None).await, crate::Reply::Nothing)
        });
        tokio::select! {
            nothing = calling => panic!("{session}: no order, Reply::Nothing = {}", nothing.unwrap()),
            sends = chain.sent(1) => assert_eq!(sends[0].1, "market.order", "{session}"),
        }
    }
}

#[tokio::test]
async fn a_returned_next_reports_failure_without_paying_twice() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "dm87", DM, &dear);
    let session = client.session("dm87", MODEL).unwrap();
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, 1234).await })
    };
    chain.sent(1).await;
    chain.push(STREAM, "tee.stream.refunded", json!({"amount":"1234"}));
    within(async {
        assert_eq!(funding.await.unwrap(), Err(Error::Failed));
    })
    .await;
    assert_eq!(chain.sends().len(), 1);
}

/// An explicit fund whose `next` meets a deal that started closing gets
/// its S7 refund, not a funding; the call ends with `Closed`.
#[tokio::test]
async fn sdk_a_fund_that_meets_a_closing_deal_returns_closed() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "dm07", DM, &dear);
    let session = client.session("dm07", MODEL).unwrap();
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, 1234).await })
    };
    chain.sent(1).await;
    // The deal closes before the `next` reaches it; the Stream sends the money back (S7).
    chain.push(
        STREAM,
        "tee.stream.closing",
        json!({"requested_at":NOW + 10}),
    );
    chain.push(STREAM, "tee.stream.refunded", json!({"amount": "1234"}));
    assert_eq!(funding.await.unwrap(), Err(Error::Closed));
}

/// The application closes its C7 session through the SDK (C6).
#[tokio::test]
async fn sdk_a_lazy_session_closes_through_its_handle() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "lazy", None, &dear);
    let handle = client
        .session("lazy", MODEL)
        .expect("a handle of the live lazy session");
    assert_eq!(client.close(&handle), Ok(()));
    let sends = chain.sent(1).await;
    assert_eq!((sends[0].0, sends[0].1.as_str()), (STREAM, "stream.close"));
    assert!(client.session("lazy", MODEL).is_none());
}

/// Once the application closed an automatic purchase, a call that already
/// passed the facade's handle check orders no new deal under that handle.
#[tokio::test]
async fn sdk_a_closed_automatic_purchase_is_not_reopened() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "aa08", AA, &dear);
    let handle = client.session("aa08", MODEL).unwrap();
    assert_eq!(client.close(&handle), Ok(()));
    // The interleaving: `Client::chat` checked the handle before the close, then calls the buyer.
    let buyer = client.buyer().clone();
    let calling = tokio::spawn(async move {
        let body = json!({"model": MODEL, "messages": []});
        matches!(
            buyer
                .chat_as(body, Some("aa08"), true, None, &Default::default())
                .await,
            (None, crate::Reply::Nothing)
        )
    });
    // The close is the one send; an order would be a second.
    tokio::select! {
        nothing = calling => assert!(nothing.unwrap()),
        sends = chain.sent(2) => panic!("a closed purchase sent {:?}", sends[1].1),
    }
    assert!(chain.sends().iter().all(|s| s.1 != "market.order"));
}

/// The successor that a C4 move orders for an automatic purchase keeps the
/// purchase in its C9 record, which `Client::chat` reads for its handle check after the move.
#[tokio::test]
async fn sdk_an_automatic_successor_keeps_the_purchase() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "aa09", AA, &dear);
    let handle = client.session("aa09", MODEL).unwrap();
    let calling = {
        let client = client.clone();
        tokio::spawn(async move {
            let body = json!({"model": MODEL, "messages": []});
            client.chat(body, Some(&handle)).await.err()
        })
    };
    // C4: the move closes the old deal and orders the successor, whose record is written first.
    let sends = chain.sent(2).await;
    calling.abort();
    let _ = calling.await;
    assert!(sends.iter().any(|s| s.1 == "market.order"));
    let records: Vec<_> = Kept::read(disk.path())
        .into_iter()
        .filter(|kept| kept.session == "aa09")
        .map(|kept| kept.purchase)
        .collect();
    assert_eq!(records, [AA, AA]);
}

/// C6, C7: a native end retires the Stream, and the same automatic purchase can order again.
#[tokio::test]
async fn sdk_an_ended_automatic_purchase_orders_on_its_next_call() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "ended", AA, &dear);
    let handle = client.session("ended", MODEL).unwrap();
    let open = client.buyer().deal("ended", MODEL).unwrap();
    chain.push(book(), "tee.stream.ended", json!({
        "stream": hex::encode(STREAM), "seller_wallet": hex::encode(dear.seller_wallet), "handover": 1,
    }));
    let view = client.buyer().read().await;
    client.buyer().duties(&open, &view).await;
    assert!(client.buyer().deal("ended", MODEL).is_none());
    assert!(Kept::read(disk.path()).is_empty());

    let mut calling = {
        let client = client.clone();
        let handle = handle.clone();
        tokio::spawn(async move {
            client
                .chat(json!({"model":MODEL, "messages":[]}), Some(&handle))
                .await
        })
    };
    let sends = tokio::select! {
        reply = &mut calling => panic!("the next call returned {:?} without an order", reply.unwrap().err()),
        sends = chain.sent(1) => sends,
    };
    assert_eq!((sends[0].0, sends[0].1.as_str()), (book(), "market.order"));
    let kept = Kept::read(disk.path());
    assert_eq!(kept.len(), 1);
    assert_eq!((&*kept[0].session, kept[0].purchase), ("ended", AA));
    assert!(kept[0].stream.is_none());
    let mut waiting =
        std::pin::pin!(client.chat(json!({"model":MODEL, "messages":[]}), Some(&handle)));
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(waiting.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(chain.sends().len(), 1);
    // Closing a handle while the replacement order is in flight prevents another one.
    assert_eq!(client.close(&handle), Ok(()));
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"nonce":1, "to":hex::encode(book())}),
    );
    assert_eq!(calling.await.unwrap().err(), Some(Error::NoAnswer(None)));
    assert_eq!(waiting.await.err(), Some(Error::NoAnswer(None)));
    assert_eq!(chain.sends().len(), 1);
    let body = json!({"model":MODEL, "messages":[]});
    assert_eq!(
        client.chat(body, Some(&handle)).await.err(),
        Some(Error::UnknownSession)
    );
}

/// B4, G8: a manual amount that covers the first invoice exactly orders that amount
/// with the Book's tariff.
#[tokio::test]
async fn sdk_a_manual_amount_that_exactly_funds_one_invoice_is_ordered() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let worst = dear.rates.reserve(None).unwrap();
    let least = economics::deal_network_fee_for_rates(&dear.rates)
        + worst
        + economics::commission_for(worst, 50)
        + economics::request_payout_funding(worst)
        + report(&dear.rates);
    assert_eq!(least, minimum(&dear));
    let short = client
        .buy(
            MODEL,
            Selection::Direct(Box::new(selected.clone())),
            Funding::Manual(least - 1),
        )
        .await;
    assert_eq!(short, Err(Error::Insufficient { minimum: least }));
    assert!(chain.sends().is_empty());
    let mut buying = {
        let client = client.clone();
        tokio::spawn(async move {
            let direct = Selection::Direct(Box::new(selected));
            client.buy(MODEL, direct, Funding::Manual(least)).await
        })
    };
    let sends = tokio::select! {
        reply = &mut buying => panic!("the exact minimum returned {:?} without an order", reply.unwrap()),
        sends = chain.sent(1) => sends,
    };
    buying.abort();
    let _ = buying.await;
    let (to, method, fields, value) = &sends[0];
    assert_eq!((*to, method.as_str()), (book(), "market.order"));
    assert_eq!(ordered(fields), ([2; 64], dear.rates.clone()));
    assert_eq!(*value, least + order_funding());
}

/// C2, G11: a direct order that the Book refuses after it went out (the wallet's
/// `tee.call.failed` of its nonce) ends the purchase with the Book's status; no other offer is
/// ordered and the order's C9 record goes.
#[tokio::test]
async fn sdk_a_direct_order_that_the_book_refuses_orders_no_other_offer() {
    for funding in [
        Funding::Auto,
        Funding::Manual(minimum(&offer(2, 2_000_000, 0)) + 5),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        let client = Arc::new(client(&chain, disk.path()).await);
        let selected = info(&client, 2).await;
        let buying = {
            let client = client.clone();
            tokio::spawn(async move {
                let direct = Selection::Direct(Box::new(selected));
                client.buy(MODEL, direct, funding).await
            })
        };
        let sends = chain.sent(1).await;
        assert_eq!(ordered(&sends[0].2).0, [2; 64]);
        // B4: the Book refused it, `no_offer`; the Recorder's nonce of the first send is 1.
        let refused = json!({"nonce": 1, "to": hex::encode(book()), "status": 1301});
        chain.push(WALLET, "tee.call.failed", refused);
        assert_eq!(buying.await.unwrap(), Err(Error::Refused(1301)));
        assert_eq!(chain.sends().len(), 1);
        assert!(Kept::read(disk.path()).is_empty());
    }
}

/// A network whose reads take `PERIOD`, as the paced ones of `NetworkChain` do; under `hold` they end
/// only after `release`.
struct Paced {
    chain: Arc<Recorder>,
    hold: std::sync::atomic::AtomicBool,
    release: Notify,
}

const PERIOD: std::time::Duration = std::time::Duration::from_millis(500);

#[async_trait::async_trait]
impl Wallet for Paced {
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.chain.send(to, method, fields, value).await
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.chain.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.event_view().await.unwrap_or_default()
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        tokio::time::sleep(PERIOD).await;
        if self.hold.load(SeqCst) {
            self.release.notified().await;
        }
        self.chain.event_view().await
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.chain.account_data(account).await
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.chain.initialized_stream(book, stream, counter).await
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, account: [u8; 64]) {
        self.chain.follow(account)
    }
}

/// A client over a paced network that read the offers just now, and the offer of seller 2.
async fn paced(disk: &Path) -> (Arc<Paced>, Arc<Client>, OfferInfo) {
    let wallet = Arc::new(Paced {
        chain: chain().0,
        hold: false.into(),
        release: Notify::new(),
    });
    let client = Arc::new(start(wallet.clone(), disk).await);
    let selected = info(&client, 2).await;
    (wallet, client, selected)
}

fn buying(client: &Arc<Client>, offer: OfferInfo) -> JoinHandle<Result<Session, Error>> {
    let client = client.clone();
    tokio::spawn(async move {
        let direct = Selection::Direct(Box::new(offer));
        let bought = client.buy(MODEL, direct, Funding::Auto);
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), bought).await;
        ended.expect("the purchase ends")
    })
}

/// B3: the Book lost the offer.
fn withdraw(chain: &Recorder, offer: &OfferInfo) {
    chain.push(
        book(),
        "tee.offer.deleted",
        json!({"seller_wallet":hex::encode(offer.seller_wallet),
            "provider":hex::encode(digest(&offer.provider)),"signed_at":offer.signed_at}),
    );
}

/// C11, B4, G11: a purchase orders from the view that the background read last, without another
/// read. The Book refuses an offer that left it after that view, and the purchase names its status.
#[tokio::test]
async fn sdk_a_purchase_orders_from_the_background_view() {
    let disk = tempfile::tempdir().unwrap();
    let (wallet, client, selected) = paced(disk.path()).await;
    let chain = &wallet.chain;
    withdraw(chain, &selected);
    let reads = chain.event_reads.load(SeqCst);
    let buying = buying(&client, selected);
    let (to, method, fields, _) = within(chain.sent(1)).await.remove(0);
    let read = chain.event_reads.load(SeqCst);
    assert_eq!(read, reads, "no read between the call and its order");
    assert_eq!((to, method.as_str()), (book(), "market.order"));
    assert_eq!(ordered(&fields).0, [2; 64]);
    // B4: `no_offer`.
    let refused = json!({"nonce": 1, "to": hex::encode(book()), "status": 1301});
    chain.push(WALLET, "tee.call.failed", refused);
    assert_eq!(buying.await.unwrap(), Err(Error::Refused(1301)));
    assert_eq!(chain.sends().len(), 1);
    assert!(Kept::read(disk.path()).is_empty());
}

/// C11: without a current background view a purchase waits for the next one: after a failed read, and
/// while the next read takes longer than the last one. Here that view shows that the offer left the
/// Book, so nothing is ordered.
#[tokio::test]
async fn sdk_a_purchase_waits_for_a_view_when_the_background_has_no_current_one() {
    let disk = tempfile::tempdir().unwrap();
    let (wallet, client, selected) = paced(disk.path()).await;
    wallet.chain.unavailable.store(true, SeqCst);
    withdraw(&wallet.chain, &selected);
    tokio::time::sleep(PERIOD * 2).await;
    let refused = buying(&client, selected.clone()).await.unwrap();
    assert_eq!(refused, Err(Error::Transport));
    wallet.chain.unavailable.store(false, SeqCst);
    let refused = buying(&client, selected).await.unwrap();
    assert_eq!(refused, Err(Error::Unavailable));
    assert!(wallet.chain.sends().is_empty());

    let disk = tempfile::tempdir().unwrap();
    let (wallet, client, selected) = paced(disk.path()).await;
    wallet.hold.store(true, SeqCst);
    withdraw(&wallet.chain, &selected);
    tokio::time::sleep(PERIOD * 2).await;
    let buying = buying(&client, selected);
    tokio::time::sleep(PERIOD).await;
    assert!(!buying.is_finished() && wallet.chain.sends().is_empty());
    wallet.hold.store(false, SeqCst);
    wallet.release.notify_waiters();
    assert_eq!(buying.await.unwrap(), Err(Error::Unavailable));
    assert!(wallet.chain.sends().is_empty());
}

/// C1: a direct selection buys the offer that the automatic choice of the same client does not
/// take (sorted by price, it takes the cheap one).
#[tokio::test]
async fn sdk_direct_selection_takes_an_offer_that_the_ranking_would_not() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    client.sort(Some(crate::Sort::Price));
    let amount = minimum(&dear).max(minimum(&cheap));
    let selected = info(&client, 2).await;
    for (count, selection) in [
        (1, Selection::Auto),
        (2, Selection::Direct(Box::new(selected))),
    ] {
        let buying = {
            let client = client.clone();
            tokio::spawn(async move { client.buy(MODEL, selection, Funding::Manual(amount)).await })
        };
        chain.sent(count).await;
        buying.abort();
        let _ = buying.await;
    }
    let sends = chain.sends();
    assert_eq!(sends.len(), 2);
    assert_eq!(ordered(&sends[0].2).0, [1; 64], "C1 by price");
    assert_eq!(ordered(&sends[1].2), ([2; 64], dear.rates.clone()));
}

/// C1 step 6: a listed offer shows its median speed and first-token time over the Book's status 1
/// and 6 events of the window, rounded down, each with the number of its values; an offer without
/// a measured answer shows none.
#[tokio::test]
async fn sdk_an_offer_shows_its_measured_speed_and_first_token_time() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, _) = chain();
    let mut deal = terms(&Keys::fresh(), &cheap);
    deal[..32].copy_from_slice(&book()[..32]);
    publish_deployment(&chain, &deal, &cheap.rates);
    // C1, cases 1ec38229 and 0d8afac8: all three observations
    // have the very same publication time and come in signed order.
    use tee_market_api::{ClosedArgs, InvoiceList, InvoiceRow};
    let answer = |n, status, output, first_token_ms, generation_ms| InvoiceRow {
        n,
        first_token_ms,
        generation_ms,
        status,
        code: if status == 4 { 502 } else { 200 },
        usage: if output > 0 {
            vec![tee_market_api::LineCount {
                line: 4,
                count: output,
            }]
        } else {
            vec![]
        },
    };
    for (hash, rows) in [
        (
            1,
            vec![
                answer(9, 1, 100, 400, 1000),
                answer(2, 6, 201, 601, 1000),
                answer(7, 1, 1, 401, 0),
            ],
        ),
        (2, vec![answer(4, 4, 0, 1, 1)]),
    ] {
        let args = ClosedArgs {
            list: InvoiceList { rows },
            rates: cheap.rates.clone(),
            seller_wallet: tee_market_api::Address(cheap.seller_wallet),
            provider_id: digest(&cheap.provider),
            commission_bp: 50,
            amount: 0,
            report_hash: [hash; 32],
        };
        let report = Event {
            chain_order: String::new(),
            id: vec![hash; 36],
            block_time: NOW,
            source: book(),
            name: "tee.request.closed".to_owned(),
            data: json!({"stream":hex::encode(&deal[..64]),"seller_wallet":hex::encode(cheap.seller_wallet),
                "report_hash":hex::encode(args.report_hash),"count":args.list.rows.len(),"amount":"0","commission":"0",
                "rows":report_rows(&args.list)}),
        };
        for observation in
            crate::network::results(&report, &args.rates, args.commission_bp).unwrap()
        {
            chain.push(book(), "tee.request.closed", observation.data);
        }
    }
    let client = client(&chain, disk.path()).await;
    let shown = info(&client, 1).await;
    // The medians of 100 and 201, and of 400, 401 and 601.
    let measured = |median, answers| Some(Measured { median, answers });
    assert_eq!(shown.tokens_per_second, measured(150, 2));
    assert_eq!(shown.first_token_ms, measured(401, 3));
    let unmeasured = info(&client, 2).await;
    assert_eq!(unmeasured.tokens_per_second, None);
    assert_eq!(unmeasured.first_token_ms, None);
}

/// G6: a manual amount whose sum with the Book's tariff exceeds u128 is refused before any record
/// or send, in `buy`, in the order itself and in `fund`, and leaves no pending funding behind; the
/// largest amount that fits is sent exactly.
#[tokio::test]
async fn sdk_a_manual_amount_beyond_u128_is_refused_before_any_send() {
    let largest = u128::MAX - order_funding();
    let largest_next = u128::MAX - next_funding();
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    for amount in [largest + 1, u128::MAX] {
        let direct = Selection::Direct(Box::new(selected.clone()));
        let refused = client.buy(MODEL, direct, Funding::Manual(amount)).await;
        assert_eq!(refused.err(), Some(Error::Invalid));
        let key = ("dm10".to_owned(), MODEL.to_owned());
        let ordered = client
            .buyer()
            .order_funded(&key, &dear, Some((true, Some(amount))), &Default::default())
            .await;
        assert!(ordered.is_none());
    }
    assert!(chain.sends().is_empty());
    assert!(Kept::read(disk.path()).is_empty());

    deal(&client, &chain, disk.path(), "dm10", DM, &dear);
    let session = client.session("dm10", MODEL).unwrap();
    for amount in [largest_next + 1, u128::MAX] {
        assert_eq!(client.fund(&session, amount).await, Err(Error::Invalid));
    }
    assert!(chain.sends().is_empty());
    // No pending funding is left: the largest amount goes out at once, exactly.
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, largest_next).await })
    };
    let sends = chain.sent(1).await;
    funding.abort();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].1, "market.next");
    assert_eq!(sends[0].3, u128::MAX);

    let buying = {
        let client = client.clone();
        tokio::spawn(async move {
            let direct = Selection::Direct(Box::new(selected));
            client.buy(MODEL, direct, Funding::Manual(largest)).await
        })
    };
    let sends = chain.sent(2).await;
    buying.abort();
    let _ = buying.await;
    assert_eq!(sends[1].1, "market.order");
    assert_eq!(sends[1].3, u128::MAX);
}

/// C1: the application's own filter applies to the SDK's listing and its automatic selection,
/// before ranking: with the cheap seller 1 excluded, the listing and the order name seller 2.
#[tokio::test]
async fn sdk_the_buyers_filter_applies_before_the_automatic_choice() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    client.allow(Some(Arc::new(|_, offer, _| offer.seller_wallet != [1; 64])));
    let listed: Vec<u8> = client
        .offers(MODEL)
        .await
        .offers
        .iter()
        .map(|offer| offer.seller_wallet[0])
        .collect();
    assert_eq!(listed, [2]);
    let buying = {
        let client = client.clone();
        tokio::spawn(async move { client.buy(MODEL, Selection::Auto, Funding::Auto).await })
    };
    let sends = chain.sent(1).await;
    buying.abort();
    let _ = buying.await;
    assert_eq!(sends[0].1, "market.order");
    assert_eq!(ordered(&sends[0].2).0, dear.seller_wallet);
}

/// S1 of an extended deal with `dear`.
fn stream_terms(dear: &Offer) -> tee_market_api::StreamTerms {
    use tee_market_api::{Address, CoveredTerms, Seller, StreamTerms};
    StreamTerms {
        flags: 0,
        model_hash: Sha256::digest(MODEL).into(),
        model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
        buyer_wallet: Address([0x77; 64]),
        buyer_pubkey: [0x78; 32],
        buyer_box_pubkey: [0x79; 32],
        seller: Seller {
            wallet: Address(dear.seller_wallet),
            miner_pubkey: dear.miner_pubkey,
            tls_spki_sha256: dear.tls_spki_sha256,
            rates: dear.rates.clone(),
            provider: dear.provider.as_bytes().to_vec(),
        },
        commission_bp: 50,
        deal_money: 1_000_000,
        handover_backing: economics::deal_network_fee_for_rates(&dear.rates),
        protected: None,
        covered: Some(CoveredTerms {
            lease: Address([0x7a; 64]),
            beneficiary: Address([0x7b; 64]),
            authorization_id: [0x7c; 32],
            referral_bp: 0,
            lease_ends_at: NOW + 1000,
        }),
    }
}
/// The state of a handed-over deal whose seller was heard at `last_activity`.
fn stream_state(
    terms: tee_market_api::StreamTerms,
    last_activity: u64,
) -> tee_market_api::StreamState {
    tee_market_api::StreamState {
        terms,
        last_activity,
        ends_at: 0,
        done: false,
        handover_sent: true,
        funded: 1000,
        paid: 0,
        epoch: Default::default(),
        low: 2,
        window: [0; tee_market_api::WINDOW_BYTES],
        remaining_allocations: None,
    }
}

/// C1, W3: an extended deal leaves the offer of its order listed while the Book holds that offer,
/// and an offer whose seller has a later registration with another TLS hash is no longer listed.
#[tokio::test]
async fn sdk_listing_follows_the_latest_registration() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let client = client(&chain, disk.path()).await;
    let s1 = stream_terms(&dear);
    // 600d0ba6: finalized Stream effects without #15 leave SDK usage
    // unverified. A hole and a number below the bitmap supply no inclusion.
    let mut snapshot = stream_state(s1.clone(), NOW);
    snapshot.close(4);
    snapshot.close(2);
    let mut funds = crate::Money::new(dear.rates.clone(), 50, &Fees::market());
    funds.open.extend([(1, 10), (2, 20), (3, 30), (4, 40)]);
    funds.reconcile_usage(&snapshot);
    funds.reconcile_usage(&snapshot);
    assert_eq!(funds.open.keys().copied().collect::<Vec<_>>(), [1, 3]);
    let init = tee_market_api::k1::stream_init(&s1);
    let mut stream = book();
    stream[32..].fill(0x7d);
    chain.push(
        book(),
        "tee.stream.extended",
        json!({"counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream),"s1":hex::encode(&init)}),
    );
    info(&client, 2).await;
    let registration = json!({"miner_pubkey":hex::encode(cheap.miner_pubkey),
        "tls_spki_sha256":hex::encode([0x99; 32]),"expires_at":NOW + 1000});
    chain.push(cheap.seller_wallet, "tee.registration_v2", registration);
    let listed: Vec<u8> = client
        .offers(MODEL)
        .await
        .offers
        .iter()
        .map(|offer| offer.seller_wallet[0])
        .collect();
    assert_eq!(listed, [2]);
}

#[tokio::test]
async fn extended_order_rejects_an_address_that_does_not_match_native_init() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let buyer = running.buyer().clone();
    let purchase =
        tokio::spawn(async move { buyer.order(&("extended".into(), MODEL.into()), &dear).await });
    wait_orders(&chain, 1).await;
    let kept = Kept::read(disk.path()).remove(0);
    let mut s1 = original_terms(&kept.keys, &offer(2, 2_000_000, NOW - 10));
    s1.covered = Some(tee_market_api::CoveredTerms {
        lease: tee_market_api::Address([0x7a; 64]),
        beneficiary: tee_market_api::Address([0x7b; 64]),
        authorization_id: [0x7c; 32],
        referral_bp: 0,
        lease_ends_at: NOW + 1000,
    });
    let package = [0x31; 32];
    let init = tee_market_api::k1::stream_init(&s1);
    let mut stream =
        tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
    stream[63] ^= 1;
    *chain.opening.lock().unwrap() = Some((package, init.clone()));
    chain.push(
        book(),
        "tee.stream.extended",
        json!({"counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream),"s1":hex::encode(&init)}),
    );
    publish_rates(&chain, &stream, &s1.seller.rates);
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 2),
    );
    assert!(within(purchase).await.unwrap().is_none());
}

#[tokio::test]
async fn a_fresh_reader_shows_the_slots_of_the_last_sell_less_the_deals_since() {
    use std::collections::BTreeMap;
    use tee_market_api::Address;

    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let deployed = json!({"terms":hex::encode(&terms(&Keys::fresh(), &dear)[32..])});
    chain.push(book(), "tee.stream.deployed", deployed);
    // An opening whose S1 the Book has no longer names no offer.
    let mut s1 = original_terms(&Keys::fresh(), &dear);
    s1.covered = Some(tee_market_api::CoveredTerms {
        lease: Address([0x7a; 64]),
        beneficiary: Address([0x7b; 64]),
        authorization_id: [0x7c; 32],
        referral_bp: 0,
        lease_ends_at: NOW + 1000,
    });
    let stream = tee_market_api::k1::stream(&Address(book()), &[0x31; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    chain.push(
        book(),
        "tee.stream.extended",
        json!({
            "counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream)
        }),
    );
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(stream)}),
    );
    chain.push(
        book(),
        "tee.stream.reclaimed",
        json!({"stream":hex::encode(stream)}),
    );
    let running = client(&chain, disk.path()).await;
    let slots = async || -> BTreeMap<_, _> {
        let offers = running.offers(MODEL).await.offers.into_iter();
        offers
            .map(|offer| (offer.seller_wallet, offer.slots))
            .collect()
    };
    let expected =
        |dear_slots| BTreeMap::from([(cheap.seller_wallet, 3), (dear.seller_wallet, dear_slots)]);
    assert_eq!(slots().await, expected(2));
    // A renewal tells the slots that are left then.
    store(&chain, &dear);
    assert_eq!(slots().await, expected(3));
}

/// The Book account whose state has these offers with their remaining slots.
fn book_offers(offers: &[(&Offer, u32)]) -> Vec<u8> {
    use tee_market_api::{Address, Encode, Registration, StoredOffer};

    let mut state = crate::read_book_state(&book_data(Vec::new())).unwrap();
    state.init.model_hash = Sha256::digest(MODEL).into();
    for (offer, remaining_slots) in offers {
        state.offers.push(StoredOffer {
            seller_wallet: Address(offer.seller_wallet),
            provider_id: digest(&offer.provider),
            wallet_pubkey: [0x22; 32],
            registration: Registration {
                miner_pubkey: offer.miner_pubkey,
                tls_spki_sha256: offer.tls_spki_sha256,
                platform: 2,
                issued_at: NOW - 100,
                expires_at: NOW + 1000,
                release_id: [9; 32],
            },
            rates_sha256: Sha256::digest(offer.rates.to_bytes()).into(),
            provider: offer.provider.as_bytes().to_vec(),
            signed_at: offer.signed_at,
            offer_sig: [0x44; 64],
            expires_at: offer.expires_at,
            funds: economics::deal_network_fee_for_rates(&offer.rates)
                * u128::from(*remaining_slots),
            eligible: true,
            stored_at: NOW,
            slot_backing: economics::deal_network_fee_for_rates(&offer.rates),
            remaining_slots: *remaining_slots,
            replay_horizon: 0,
            protected: None,
        });
    }
    [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat()
}

/// C1, B2, B5: a new buyer has opened only the last version of a renewed offer. That one tells the
/// slots that are left, so the buyer buys from the offer and shows them.
#[tokio::test]
async fn a_renewed_offer_whose_earlier_versions_are_not_opened_is_orderable() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    chain.events.lock().unwrap().retain(|e| e.source != book());
    for signed_at in [NOW - 300, NOW - 100] {
        store(&chain, &offer(1, 1_000, signed_at));
        let mut events = chain.events.lock().unwrap();
        let data = events.last_mut().unwrap().data.as_object_mut().unwrap();
        data.remove("endpoint").unwrap();
    }
    let running = client(&chain, disk.path()).await;
    let view = running.buyer().read().await;
    assert!(running.buyer().candidates(&view, MODEL).is_empty());
    let renewal = offer(1, 1_000, NOW - 1);
    store(&chain, &renewal);
    let view = running.buyer().read().await;
    assert_eq!(running.buyer().candidates(&view, MODEL).len(), 1);
    assert_eq!(info(&running, 1).await.slots, 3);
    // B5: the last slot went with the offer.
    chain.push(
        book(),
        "tee.offer.deleted",
        json!({"seller_wallet":hex::encode(renewal.seller_wallet),
            "provider":hex::encode(digest(&renewal.provider)),"signed_at":renewal.signed_at}),
    );
    let gone = running.offers(MODEL).await;
    assert!(gone.available && gone.offers.is_empty());
}

#[tokio::test]
async fn fresh_reader_uses_native_slots_after_an_extended_init_was_reclaimed() {
    use std::collections::BTreeMap;
    use tee_market_api::Address;

    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    // B5: an ordinary deal of the same offer opened too; its counter is in the compact terms.
    let ordinary = json!({"terms":hex::encode(&terms(&Keys::fresh(), &dear)[32..])});
    chain.push(book(), "tee.stream.deployed", ordinary);
    let mut s1 = original_terms(&Keys::fresh(), &dear);
    s1.covered = Some(tee_market_api::CoveredTerms {
        lease: Address([0x7a; 64]),
        beneficiary: Address([0x7b; 64]),
        authorization_id: [0x7c; 32],
        referral_bp: 0,
        lease_ends_at: NOW + 1000,
    });
    let stream = tee_market_api::k1::stream(&Address(book()), &[0x31; 32], 1, &s1).0;
    let init = tee_market_api::k1::stream_init(&s1);
    chain.push(
        book(),
        "tee.stream.extended",
        json!({
            "counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream)
        }),
    );
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(stream)}),
    );
    chain.push(
        book(),
        "tee.stream.reclaimed",
        json!({"stream":hex::encode(stream)}),
    );
    *chain.book_state.lock().unwrap() = Some(book_offers(&[(&cheap, 3), (&dear, 1)]));
    let running = client(&chain, disk.path()).await;
    let slots: BTreeMap<_, _> = running
        .offers(MODEL)
        .await
        .offers
        .into_iter()
        .map(|offer| (offer.seller_wallet, offer.slots))
        .collect();
    assert_eq!(
        slots,
        BTreeMap::from([(cheap.seller_wallet, 3), (dear.seller_wallet, 1)])
    );
}

#[tokio::test]
async fn covered_deployment_retries_missing_s1() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let kept = Kept {
        keys: Keys::fresh(),
        session: "covered".into(),
        model: MODEL.into(),
        stream: None,
        next: 1,
        exposure: Default::default(),
        purchase: AA,
        topped: None,
    };
    kept.write(disk.path());
    let mut s1 = original_terms(&kept.keys, &dear);
    s1.covered = Some(tee_market_api::CoveredTerms {
        lease: tee_market_api::Address([0x7a; 64]),
        beneficiary: tee_market_api::Address([0x7b; 64]),
        authorization_id: [0x7c; 32],
        referral_bp: 0,
        lease_ends_at: NOW + 1000,
    });
    let init = tee_market_api::k1::stream_init(&s1);
    let stream =
        tee_market_api::k1::stream(&tee_market_api::Address(book()), &[0x31; 32], 1, &s1).0;
    chain.push(
        book(),
        "tee.stream.extended",
        json!({"counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream)}),
    );
    publish_rates(&chain, &stream, &dear.rates);
    let waiter = {
        let buyer = running.buyer().clone();
        let kept = kept.clone();
        tokio::spawn(async move { buyer.deployed(book(), &kept, Sent::Unknown(Some(1))).await })
    };
    within(async {
        while chain
            .account_reads
            .load(std::sync::atomic::Ordering::SeqCst)
            < 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    *chain.book_state.lock().unwrap() = Some(book_data(tee_market_api::book::stream_init_records(
        stream[32..].try_into().unwrap(),
        1,
        &init,
    )));
    assert_eq!(
        within(waiter).await.unwrap(),
        crate::compact_terms(stream, 1, &s1).map(|terms| (terms, dear.rates.clone()))
    );
    info(&running, 2).await;
}

/// B14, C9: a covered order's deploy failed and a stranger reclaimed its money before the client
/// read the deal's terms, so no account holds them any more. The keys and the order record are
/// deleted and the session's next order goes out, both in a running client and at a restart that
/// reads all the events at once. Before the reclaim, or for another order's key, they stay.
#[tokio::test]
async fn c9_a_covered_order_reclaimed_by_a_stranger_releases_its_keys_and_session() {
    use tee_market_api::{CoveredOrder, Decode, OrderArgs};
    for restarted in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        *chain.book_state.lock().unwrap() = Some(book_data(Vec::new()));
        let mut running = Arc::new(client(&chain, disk.path()).await);
        let body = json!({"model":MODEL,"messages":[],"session_id":"reclaimed"});
        let call = |client: &Arc<Client>| {
            let (client, body) = (client.clone(), body.clone());
            tokio::spawn(async move { client.chat(body, None).await })
        };
        let mut first = call(&running);
        wait_orders(&chain, 1).await;
        let kept = Kept::read(disk.path()).remove(0);
        if restarted {
            running.buyer().stop();
            first.abort();
            let _ = (&mut first).await;
        }
        let mut order = OrderArgs::from_bytes(&orders(&chain)[0].2).unwrap();
        order.covered = Some(CoveredOrder {
            authorization_id: [0x7c; 32],
            expected_w1_nonce: 1,
        });
        let row = |counter: u64, order: &OrderArgs| {
            let mut stream = book();
            stream[32..].fill(counter as u8);
            let data = json!({"counter":counter,"init_data_hash":hex::encode([0x7d; 32]),"mask":2,
                "stream":hex::encode(stream),"buyer_pubkey":hex::encode(order.buyer_pubkey)});
            (data, json!({"stream":hex::encode(stream)}))
        };
        let (opening, stream) = row(1, &order);
        order.buyer_pubkey = [0x78; 32];
        let (other, other_stream) = row(2, &order);
        for (opening, stream) in [(&other, &other_stream), (&opening, &stream)] {
            chain.push(book(), "tee.stream.extended", opening.clone());
            chain.push(book(), "tee.stream.failed", stream.clone());
        }
        chain.push(book(), "tee.stream.reclaimed", other_stream);
        if restarted {
            // Failed but not reclaimed: its terms may still be read, so the keys stay.
            running = Arc::new(client(&chain, disk.path()).await);
        }
        for _ in 0..3 {
            running.buyer().read().await;
            tokio::task::yield_now().await;
        }
        assert!(kept.file(disk.path()).exists());
        assert_eq!(orders(&chain).len(), 1);

        chain.push(book(), "tee.stream.reclaimed", stream);
        if restarted {
            running.buyer().stop();
            running = Arc::new(client(&chain, disk.path()).await);
            assert!(!kept.file(disk.path()).exists());
            // Windows keeps the lock file of the directory (`open_directory`).
            let left = std::fs::read_dir(disk.path()).unwrap().count();
            assert_eq!(left, usize::from(cfg!(windows)));
        }
        // The running call moves to its next offer; the restarted session orders again, from an
        // offer that no unopened deal can have used up.
        if restarted {
            store(&chain, &offer(3, 1_000, NOW - 10));
            running.buyer().read().await;
            first = call(&running);
        }
        wait_orders(&chain, 2).await;
        assert!(!kept.file(disk.path()).exists());
        running.buyer().stop();
        first.abort();
    }
}

/// A paid protected deal waits for the read of its terms: no answer closes nothing.
#[tokio::test]
async fn an_unread_opening_does_not_refuse_a_paid_protected_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let mut s1 = original_terms(&Keys::fresh(), &dear);
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0x71; 32],
        offer_evidence_sha256: [0x72; 32],
    };
    s1.protected = Some(protected);
    let init = tee_market_api::k1::stream_init(&s1);
    let stream =
        tee_market_api::k1::stream(&tee_market_api::Address(book()), &[0x31; 32], 1, &s1).0;
    chain.push(
        book(),
        "tee.stream.extended",
        json!({"counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":1,"stream":hex::encode(stream)}),
    );
    let buyer = running.buyer().clone();
    let extended = |view: &crate::View| {
        view.newest(book(), "tee.stream.extended", |_| true)
            .map(drop)
    };
    within(buyer.wait(extended)).await;
    let view = buyer.view.lock().unwrap().clone();
    let reads = || {
        chain
            .account_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = reads();
    let terms = tokio::spawn(async move { buyer.protected_terms(book(), &stream, &view).await });
    within(async {
        while reads() < before + 5 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(!terms.is_finished());
    *chain.book_state.lock().unwrap() = Some(book_data(tee_market_api::book::stream_init_records(
        stream[32..].try_into().unwrap(),
        1,
        &init,
    )));
    assert_eq!(within(terms).await.unwrap(), Some(Some(protected)));
}

/// The sends of one purchase from the client's start to the end of its deal, with a manual
/// funding, while the `count` reads from number `at` get no answer; and the number of its reads.
async fn purchase_with_silence(at: usize, count: usize) -> (Vec<(String, u128)>, usize) {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.silent.lock().unwrap() = (at, count);
    let client = Arc::new(client(&chain, disk.path()).await);
    // An application repeats what no network answer refused.
    let selected = loop {
        let offers = client.offers(MODEL).await;
        let mut found = offers.offers.into_iter();
        if let Some(offer) = found.find(|offer| offer.seller_wallet == [2; 64]) {
            break offer;
        }
        tokio::task::yield_now().await;
    };
    let buying = {
        let (client, funding) = (client.clone(), Funding::Manual(minimum(&dear) + 7));
        tokio::spawn(async move {
            loop {
                let selected = Selection::Direct(Box::new(selected.clone()));
                match client.buy(MODEL, selected, funding).await {
                    Err(Error::Transport) => tokio::task::yield_now().await,
                    bought => return bought.unwrap(),
                }
            }
        })
    };
    wait_orders(&chain, 1).await;
    let kept = Kept::read(disk.path()).remove(0);
    let s1 = original_terms(&kept.keys, &dear);
    let book_address = tee_market_api::Address(book());
    let stream = tee_market_api::k1::stream(&book_address, &[0x31; 32], 1, &s1).0;
    *chain.opening.lock().unwrap() = Some(([0x31; 32], tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 1, &s1).unwrap(),
        &dear.rates,
    );
    let handover = signed_handover(stream, &kept.keys, 2);
    chain.push(stream, "tee.stream.funded", json!({}));
    chain.push(stream, "tee.stream.handover", handover);
    let session = within(buying).await.unwrap();
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move {
            loop {
                match client.fund(&session, 1234).await {
                    Err(Error::Transport) => tokio::task::yield_now().await,
                    funded => return funded,
                }
            }
        })
    };
    within(chain.sent(2)).await;
    chain.push(stream, "tee.stream.funded", json!({}));
    assert_eq!(within(funding).await.unwrap(), Ok(()));
    client.close(&session).unwrap();
    within(chain.sent(3)).await;
    chain.push(
        stream,
        "tee.stream.closing",
        json!({"requested_at":NOW + 1200}),
    );
    let ended = json!({"stream":hex::encode(stream)});
    chain.push(book(), "tee.stream.ended", ended);
    until(&client, session.id(), SessionState::Ended).await;
    let sends = chain.sends().into_iter().map(|send| (send.1, send.3));
    (sends.collect(), chain.asked.load(SeqCst))
}

/// No answer to any one read, or to all of them for long, gives up a purchase or pays it twice.
#[tokio::test]
async fn a_purchase_goes_on_whichever_read_has_no_answer() {
    let (sends, reads) = purchase_with_silence(0, 0).await;
    let methods: Vec<_> = sends.iter().map(|send| send.0.as_str()).collect();
    assert_eq!(methods, ["market.order", "market.next", "stream.close"]);
    for at in 1..=reads {
        for count in [1, 300] {
            let silent = purchase_with_silence(at, count).await.0;
            assert_eq!(silent, sends, "read {at} and {count}");
        }
    }
}

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(2), future)
        .await
        .expect("the expected Buyer transition did not occur")
}

async fn poll_once<T>(
    mut future: std::pin::Pin<&mut impl std::future::Future<Output = T>>,
) -> std::task::Poll<T> {
    std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await
}

fn orders(chain: &Recorder) -> Sends {
    chain
        .sends()
        .into_iter()
        .filter(|s| s.1 == "market.order")
        .collect()
}

async fn wait_orders(chain: &Recorder, count: usize) {
    within(async {
        while orders(chain).len() < count {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test]
async fn cancelled_implicit_order_blocks_the_next_order_until_its_native_outcome() {
    for deployed in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, cheap, _) = chain();
        let client = Arc::new(client(&chain, disk.path()).await);
        client.sort(Some(crate::Sort::Price));
        let body = json!({"model":MODEL, "messages":[], "session_id":"implicit"});
        let first = tokio::spawn({
            let (client, body) = (client.clone(), body.clone());
            async move { client.chat(body, None).await }
        });
        wait_orders(&chain, 1).await;
        let second = client.chat(body, None);
        tokio::pin!(second);
        // C2: a call that already waits keeps the deal of the order; one that comes after the last
        // waiting call has left gets another deal.
        if !deployed {
            assert!(poll_once(second.as_mut()).await.is_pending());
        }
        first.abort();
        assert!(first.await.is_err());
        assert!(poll_once(second.as_mut()).await.is_pending());
        assert_eq!(orders(&chain).len(), 1);

        if deployed {
            let kept = Kept::read(disk.path()).pop().unwrap();
            let terms = original_terms(&kept.keys, &cheap);
            publish_deployment(
                &chain,
                &crate::compact_terms(STREAM, 1, &terms).unwrap(),
                &terms.seller.rates,
            );
        } else {
            chain.push(
                WALLET,
                "tee.call.failed",
                json!({"nonce":1,"to":hex::encode(book()),"status":tee_market_api::status::CLOSED}),
            );
        }
        within(async {
            tokio::select! {
                _ = &mut second => panic!("the waiting call did not order after resolution"),
                () = wait_orders(&chain, 2) => {}
            }
        })
        .await;
        assert_eq!(ordered(&orders(&chain)[1].2).0, [2; 64]);
    }
}

#[tokio::test]
async fn implicit_order_without_a_nonce_releases_the_session() {
    use std::sync::atomic::Ordering::SeqCst;
    for restart in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        let running = client(&chain, disk.path()).await;
        let body = json!({"model":MODEL, "messages":[], "session_id":"unsent"});
        chain.hold.store(true, SeqCst);
        {
            let first = running.chat(body.clone(), None);
            tokio::pin!(first);
            within(async {
                tokio::select! {
                    _ = &mut first => panic!("the order returned before nonce allocation"),
                    () = async {
                        while chain.held.load(SeqCst) == 0 {
                            tokio::task::yield_now().await;
                        }
                    } => {}
                }
            })
            .await;
            assert!(orders(&chain).is_empty());
            snapshot_state(disk.path(), snapshot.path());
        }
        chain.hold.store(false, SeqCst);
        let active = if restart {
            running.shutdown();
            client(&chain, snapshot.path()).await
        } else {
            running
        };
        within(async {
            tokio::select! {
                _ = active.chat(body, None) => panic!("the session did not order"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
    }
}

#[tokio::test]
async fn cancelled_wallet_send_keeps_the_order_nonce_for_native_refusal() {
    for restart in [true, false] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        *chain.delayed_nonce.lock().unwrap() = Some(1);
        let running = Arc::new(client(&chain, disk.path()).await);
        let body = json!({"model":MODEL, "messages":[], "session_id":"sending"});
        let first = tokio::spawn({
            let (running, body) = (running.clone(), body.clone());
            async move { running.chat(body, None).await }
        });
        wait_orders(&chain, 1).await;
        first.abort();
        assert!(first.await.err().unwrap().is_cancelled());
        let running = if restart {
            drop(running);
            Arc::new(client(&chain, disk.path()).await)
        } else {
            running
        };
        let second = running.chat(body, None);
        tokio::pin!(second);
        assert!(poll_once(second.as_mut()).await.is_pending());
        assert_eq!(orders(&chain).len(), 1);
        chain.push(
            WALLET,
            "tee.call.failed",
            json!({"nonce":1,"to":hex::encode(book()),"status":tee_market_api::status::CLOSED}),
        );
        within(async {
            tokio::select! {
                _ = &mut second => panic!("the session did not order after the native refusal"),
                () = wait_orders(&chain, 2) => {}
            }
        })
        .await;
    }
}

#[tokio::test]
async fn cancellation_with_an_unavailable_state_directory_stops_the_buyer() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, disk.path()).await;
    let body = json!({"model":MODEL, "messages":[], "session_id":"cancel-on-disk-error"});
    {
        let call = running.chat(body.clone(), None);
        tokio::pin!(call);
        within(async {
            tokio::select! {
                _ = &mut call => panic!("the order resolved before cancellation"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
        disk.close().unwrap();
    }
    assert_eq!(
        within(running.chat(body, None)).await.err(),
        Some(Error::NoAnswer(None))
    );
    assert_eq!(orders(&chain).len(), 1);
}

#[tokio::test]
async fn restarted_implicit_order_blocks_the_next_order_until_its_native_refusal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = Arc::new(client(&chain, disk.path()).await);
    let body = json!({"model":MODEL, "messages":[], "session_id":"implicit"});
    let first = tokio::spawn({
        let (running, body) = (running.clone(), body.clone());
        async move { running.chat(body, None).await }
    });
    wait_orders(&chain, 1).await;
    first.abort();
    assert!(first.await.is_err());
    drop(running);

    let restarted = client(&chain, disk.path()).await;
    let second = restarted.chat(body, None);
    tokio::pin!(second);
    assert!(poll_once(second.as_mut()).await.is_pending());
    assert_eq!(orders(&chain).len(), 1);
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"nonce":1,"to":hex::encode(book()),"status":tee_market_api::status::CLOSED}),
    );
    within(async {
        tokio::select! {
            _ = &mut second => panic!("the restarted client did not order after resolution"),
            () = wait_orders(&chain, 2) => {}
        }
    })
    .await;
}

/// P19, C9: the message of an order that never ran, as after a stop of the program before it went
/// out or a node that was not reached, holds the session only until that is known: then the next
/// call orders once again, over a restart too.
#[tokio::test]
async fn restarted_implicit_order_that_never_ran_is_replaced_once() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, disk.path()).await;
    let body = json!({"model":MODEL, "messages":[], "session_id":"implicit"});
    {
        let first = running.chat(body.clone(), None);
        tokio::pin!(first);
        within(async {
            tokio::select! {
                _ = &mut first => panic!("the order has no outcome yet"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
    }
    running.shutdown();

    let restarted = client(&chain, disk.path()).await;
    let second = restarted.chat(body, None);
    tokio::pin!(second);
    assert!(poll_once(second.as_mut()).await.is_pending());
    settle().await;
    assert_eq!(orders(&chain).len(), 1, "the first order can still run");
    chain.unconsumed.lock().unwrap().insert(1);
    within(async {
        tokio::select! {
            _ = &mut second => panic!("the restarted client did not order again"),
            () = wait_orders(&chain, 2) => {}
        }
    })
    .await;
    assert!(poll_once(second.as_mut()).await.is_pending());
    settle().await;
    assert_eq!(orders(&chain).len(), 2);
}

/// G11: a `next` that never ran lets the deal be topped up again; one that funded the deal is over
/// and is asked about no more.
#[tokio::test]
async fn a_top_up_that_never_ran_is_released_and_a_funded_one_is_not_asked_about() {
    for funded in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let running = client(&chain, disk.path()).await;
        let open = observed_deal(&running, disk.path(), "top-up", &dear, DM);
        publish_deployment(&chain, &open.terms, &open.rates);
        let buyer = running.buyer();
        let fundings = |view: &View| buyer.money(&open, view).fundings;
        let at = fundings(&*buyer.read().await);
        if funded {
            chain.push(open.deal.stream, "tee.stream.funded", json!({"amount":"1"}));
        }
        // The background reader is past the view without the payment.
        settle().await;
        buyer.set_topped(&open, |topped| *topped = Some((at, Some(7))));
        chain.unconsumed.lock().unwrap().insert(7);
        let view = buyer.read().await;
        assert_eq!(fundings(&view), at + u128::from(funded));
        buyer.duties(&open, &view).await;
        let left = funded.then_some((at, Some(7)));
        assert_eq!(*open.topped.lock().unwrap(), left);
    }
}

#[tokio::test]
async fn startup_removes_only_abandoned_buyer_record_temporaries() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let nonce = hex::encode([3; 16]);
    let short = hex::encode([4; 32]);
    let long = hex::encode([5; 64]);
    let abandoned = [
        format!("{short}.{nonce}.new"),
        format!("{short}.purchase.{nonce}.new"),
        format!("methods.json.{nonce}.new"),
        format!("{long}.close.{nonce}.new"),
        format!("{long}.reclaim.{nonce}.new"),
        format!("{long}-7.record.{nonce}.new"),
    ];
    let unrelated = [
        format!("notes.{nonce}.new"),
        format!("{short}.notes.{nonce}.new"),
        format!("{long}-x.record.{nonce}.new"),
    ];
    for file in abandoned.iter().chain(&unrelated) {
        std::fs::write(disk.path().join(file), b"temporary").unwrap();
    }
    let _running = client(&chain, disk.path()).await;
    for file in abandoned {
        assert!(!disk.path().join(&file).exists(), "{file}");
    }
    for file in unrelated {
        assert!(disk.path().join(&file).exists(), "{file}");
    }
}

#[tokio::test]
async fn shutdown_stops_the_cancelled_purchase_waiter_and_keeps_its_keys() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, disk.path()).await;
    let buyer = Arc::downgrade(running.buyer());
    let purchase = running.buy(MODEL, Selection::Auto, Funding::Auto);
    {
        tokio::pin!(purchase);
        within(async {
            tokio::select! {
                _ = &mut purchase => panic!("the purchase resolved without a native outcome"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
    }
    tokio::task::yield_now().await;
    running.shutdown();
    let reads = chain.event_reads.load(SeqCst);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(chain.event_reads.load(SeqCst), reads);
    assert!(buyer.upgrade().is_none());
    assert_eq!(Kept::read(disk.path()).len(), 1);
}

#[tokio::test]
async fn review_buyer_move_lazy_submits_only_one_unresolved_order() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "moving", None, &dear);
    let chat = |client: Arc<Client>| {
        tokio::spawn(async move {
            client
                .chat(
                    json!({"model":MODEL, "messages":[], "session_id":"moving"}),
                    None,
                )
                .await
        })
    };
    let first = chat(client.clone());
    wait_orders(&chain, 1).await;
    let second = chat(client.clone());
    // Give the second call a complete scheduler turn while the native outcome is withheld.
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert_eq!(orders(&chain).len(), 1);
    first.abort();
    second.abort();
    let _ = first.await;
    let _ = second.await;
}

#[tokio::test]
async fn review_buyer_move_refused_tries_the_remaining_offer() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    store(&chain, &offer(3, 5_000_000, NOW - 10));
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "moving", AA, &dear);
    let handle = client.session("moving", MODEL).unwrap();
    let caller = client.clone();
    let call = tokio::spawn(async move {
        caller
            .chat(json!({"model":MODEL, "messages":[]}), Some(&handle))
            .await
    });
    wait_orders(&chain, 1).await;
    let sends = chain.sends();
    let position = sends.iter().position(|s| s.1 == "market.order").unwrap();
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"nonce":position + 1, "to":hex::encode(book())}),
    );
    wait_orders(&chain, 2).await;
    let orders = orders(&chain);
    assert_ne!(ordered(&orders[0].2).0, ordered(&orders[1].2).0);
    call.abort();
    let _ = call.await;
}

#[tokio::test]
async fn review_buyer_delayed_fund_cannot_replace_the_newer_guard() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    deal(&client, &chain, disk.path(), "manual", DM, &dear);
    let session = client.session("manual", MODEL).unwrap();
    *chain.delayed_nonce.lock().unwrap() = Some(1);
    let fund = |amount, client: Arc<Client>, session: crate::sdk::Session| {
        tokio::spawn(async move { client.fund(&session, amount).await })
    };
    let first = fund(77, client.clone(), session.clone());
    within(chain.sent(1)).await;
    chain.push(STREAM, "tee.stream.funded", json!({}));
    let second = fund(99, client.clone(), session.clone());
    within(chain.sent(2)).await;
    assert_eq!(Kept::read(disk.path())[0].topped, Some((2, Some(2))));
    chain.release_send.notify_one();
    assert_eq!(within(first).await.unwrap(), Ok(()));
    assert_eq!(Kept::read(disk.path())[0].topped, Some((2, Some(2))));
    assert_eq!(client.fund(&session, 101).await, Err(Error::Pending));
    second.abort();
}

#[tokio::test]
async fn manual_fund_requires_a_current_stream_view() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    deal(&running, &chain, disk.path(), "manual", DM, &dear);
    let session = running.session("manual", MODEL).unwrap();
    let view = running.buyer().read().await;
    assert!(view.newest(STREAM, "tee.stream.funded", |_| true).is_some());
    chain
        .unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    within(async {
        tokio::select! {
            outcome = running.fund(&session, 77) => assert_eq!(outcome, Err(Error::Transport)),
            _ = chain.sent(1) => panic!("sent market.next without a current view"),
        }
    })
    .await;
    assert!(chain.sends().is_empty());
    assert_eq!(Kept::read(disk.path())[0].topped, None);
}

#[tokio::test]
async fn review_buyer_initial_empty_view_can_be_used_without_panicking() {
    let disk = tempfile::tempdir().unwrap();
    let chain = Arc::new(Recorder::default());
    let client = client(&chain, disk.path()).await;
    assert_eq!(
        client
            .buy(MODEL, Selection::Auto, Funding::Auto)
            .await
            .err(),
        Some(Error::NoOffer)
    );
}

#[tokio::test]
async fn review_buyer_discovery_follows_sellers_of_the_requested_book() {
    let disk = tempfile::tempdir().unwrap();
    let (all, _, _) = chain();
    let chain = Arc::new(Recorder {
        events: Mutex::new(all.events.lock().unwrap().clone()),
        scoped: true,
        ..Default::default()
    });
    let client = client(&chain, disk.path()).await;
    within(async {
        loop {
            if client.offers(MODEL).await.offers.len() == 2 {
                break;
            }
        }
    })
    .await;
}

/// C0, C11: the first call of a model whose Book the client did not follow waits for a read with that
/// Book, and orders from it.
#[tokio::test]
async fn the_first_chat_of_a_new_model_waits_for_the_read_of_its_book() {
    let disk = tempfile::tempdir().unwrap();
    let (all, _, _) = chain();
    let other = k1::book(&packages(), &[8; 32], "other", 0);
    store_in(&all, &other, &offer(2, 2_000_000, NOW - 10));
    let chain = Arc::new(Recorder {
        events: Mutex::new(all.events.lock().unwrap().clone()),
        scoped: true,
        ..Default::default()
    });
    let client = client(&chain, disk.path()).await;
    assert_eq!(client.offers(MODEL).await.offers.len(), 2);
    let body = json!({"model":"other", "messages":[]});
    let mut call = std::pin::pin!(client.chat(body, None));
    within(async {
        tokio::select! {
            answer = &mut call => panic!("{:?}", answer.err()),
            () = wait_orders(&chain, 1) => {}
        }
    })
    .await;
    assert_eq!(orders(&chain)[0].0, other);
}

/// B5: the compact deploy event and, directly after it, the rates of the deal.
fn publish_deployment(chain: &Recorder, compact: &[u8], rates: &Rates) {
    chain.push(
        book(),
        "tee.stream.deployed",
        json!({"terms":hex::encode(&compact[32..])}),
    );
    // The deal is in the DApp of its Book.
    let stream = [&book()[..32], &compact[32..64]].concat();
    publish_rates(chain, &stream, rates);
}

fn publish_rates(chain: &Recorder, stream: &[u8], rates: &Rates) {
    // B5: a list comes in numbered parts.
    let rates = rates.to_bytes();
    let parts = rates.chunks(60);
    let count = parts.len();
    for (at, part) in parts.enumerate() {
        let data = json!({"rates":hex::encode(part),"stream":hex::encode(stream),
            "part":at + 1,"parts":count});
        chain.push(book(), "tee.stream.rates", data);
    }
}

fn observed_stream() -> [u8; 64] {
    let mut stream = STREAM;
    stream[..32].copy_from_slice(&book()[..32]);
    stream
}

fn observed_deal(
    client: &Client,
    disk: &Path,
    id: &str,
    offer: &Offer,
    purchase: Option<(bool, bool)>,
) -> Arc<crate::Open> {
    let stream = observed_stream();
    let kept = Kept {
        keys: Keys::fresh(),
        session: id.into(),
        model: MODEL.into(),
        stream: Some(stream),
        next: 1,
        purchase,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk);
    let mut compact = terms(&kept.keys, offer);
    compact[..64].copy_from_slice(&stream);
    let deal = client
        .buyer()
        .open(compact, offer.rates.clone(), book(), kept);
    *deal.at.lock().unwrap() = breaking_seller();
    client
        .buyer()
        .sessions
        .lock()
        .unwrap()
        .insert((id.into(), MODEL.into()), deal.clone());
    deal
}

#[tokio::test]
async fn review_buyer_restart_close_keeps_the_second_close() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    {
        let client = client(&chain, disk.path()).await;
        let open = observed_deal(&client, disk.path(), "closing", &dear, DM);
        let handle = client.session("closing", MODEL).unwrap();
        client.close(&handle).unwrap();
        within(chain.sent(1)).await;
        publish_deployment(&chain, &open.terms, &open.rates);
    }
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    // Before the native outcome is known, restart retains the original closure work.
    {
        let restarted = client(&chain, disk.path()).await;
        for _ in 0..5 {
            restarted.buyer().read().await;
        }
        assert_eq!(chain.sends().len(), 1);
        assert!(restarted.session("closing", MODEL).is_none());
    }
    chain.push(
        observed_stream(),
        "tee.stream.closing",
        json!({"requested_at":NOW - 1}),
    );
    let restarted = client(&chain, disk.path()).await;
    let sends = within(chain.sent(2)).await;
    *chain.balance.lock().unwrap() = Some(0);
    for _ in 0..5 {
        restarted.buyer().read().await;
    }
    assert_eq!(chain.sends(), sends);
    assert_eq!(
        sends.iter().map(|send| send.1.as_str()).collect::<Vec<_>>(),
        ["stream.close"; 2]
    );
    assert!(restarted.session("closing", MODEL).is_none());
    assert_eq!(Kept::read(disk.path()).len(), 1);
}

#[tokio::test]
async fn review_buyer_restart_retains_open_request_exposure() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let expected;
    {
        let client = client(&chain, disk.path()).await;
        let open = observed_deal(&client, disk.path(), "exposure", &dear, DM);
        let (n, _, _) = client.buyer().request(&open, &json!({"model":MODEL})).await;
        assert_eq!(n, 1);
        expected = open.open.lock().unwrap().clone();
        assert_eq!(expected.len(), 1);
        publish_deployment(&chain, &open.terms, &open.rates);
    }
    let restarted = client(&chain, disk.path()).await;
    let deal = within(async {
        loop {
            if let Some(deal) = restarted.buyer().deals.lock().unwrap().first().cloned() {
                break deal;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(*deal.open.lock().unwrap(), expected);
}

/// C6, S5: after its request to close, the client waits for the seller's last bill while the seller
/// is heard, whatever time passes since the request; without an event of the seller's messages it
/// decides nothing. After more than 1,200 s of silence it closes the deal itself, and once more
/// when the seller was heard again before that close ran.
#[tokio::test]
async fn c6_only_the_silence_of_the_seller_lets_the_client_end_a_closing_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    let open = observed_deal(&client, disk.path(), "closing", &dear, DM);
    client
        .close(&client.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    publish_deployment(&chain, &open.terms, &open.rates);
    let stream = observed_stream();
    chain.push(
        stream,
        "tee.stream.closing",
        json!({"requested_at":NOW - 100_000}),
    );
    let read = async || {
        for _ in 0..5 {
            client.buyer().read().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        chain.sends().len()
    };
    for heard in [None, Some(NOW), Some(NOW - 1200)] {
        *chain.heard.lock().unwrap() = heard;
        assert_eq!(read().await, 1, "{heard:?}");
    }
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    within(chain.sent(2)).await;
    assert_eq!(read().await, 2);
    *chain.heard.lock().unwrap() = Some(NOW);
    let early = json!({"to":hex::encode(stream),"nonce":2,
        "status":tee_market_api::status::NOT_EXPIRED});
    chain.push(WALLET, "tee.call.failed", early);
    assert_eq!(read().await, 2);
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    let sends = within(chain.sent(3)).await;
    assert!(sends.iter().all(|send| send.1 == "stream.close"));
}

/// S5: without a message of the seller his silence begins at the Init of the deal, whose time the
/// first `tee.stream.funded` has. Later money of the buyer is no message of the seller.
#[test]
fn s5_the_silence_of_a_deal_begins_at_its_init_and_not_at_later_money() {
    let mut chain = Recorder::default();
    for amount in ["1", "2"] {
        let funded = json!({"amount":amount});
        chain.push(observed_stream(), "tee.stream.funded", funded);
    }
    let events = chain.events.get_mut().unwrap();
    events[1].block_time = NOW + 5;
    assert_eq!(crate::seller_heard(events.iter()), Some(NOW));
}

/// C4, S5: a seller that takes the request and says nothing holds it while the deal closes, and
/// until the deal ended; that is no failure of the seller.
#[tokio::test]
async fn c4_the_end_of_the_deal_ends_a_request_without_an_answer() {
    for end in ["tee.stream.ended", "tee.stream.failed"] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let client = client(&chain, disk.path()).await;
        let open = observed_deal(&client, disk.path(), "silent", &dear, DM);
        let seller = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        *open.at.lock().unwrap() = seller.local_addr().unwrap().to_string();
        let buyer = client.buyer();
        let body = json!({"model":MODEL});
        let mut request = Box::pin(buyer.request(&open, &body));
        let _silent = tokio::select! {
            _ = &mut request => panic!("a silent seller ended the request"),
            socket = seller.accept() => socket.unwrap(),
        };
        let stream = open.deal.stream;
        chain.push(stream, "tee.stream.closing", json!({"requested_at":NOW}));
        tokio::select! {
            _ = &mut request => panic!("a closing deal ended the request"),
            () = tokio::time::sleep(std::time::Duration::from_millis(300)) => {}
        }
        let data = json!({"stream":hex::encode(stream)});
        chain.push(open.book, end, data);
        let (_, answer, _) = within(request).await;
        assert!(matches!(answer, crate::Answer::Nothing));
        assert!(buyer.failed_requests.lock().unwrap().is_empty());
    }
}

/// C6: the seller's silence does not end a deal while an answer of it runs, also one that its
/// application dropped.
#[tokio::test]
async fn c6_a_deal_is_not_idle_while_its_answer_runs() {
    use tokio::io::AsyncWriteExt as _;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, mut dear) = chain();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    dear.tls_spki_sha256 = Sha256::digest(certified.key_pair.public_key_der()).into();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(ring)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let client = client(&chain, disk.path()).await;
    let open = observed_deal(&client, disk.path(), "long", &dear, DM);
    let stream = open.deal.stream;
    *chain.heard.lock().unwrap() = Some(NOW);
    let seller = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    *open.at.lock().unwrap() = seller.local_addr().unwrap().to_string();
    chain.push(stream, "tee.stream.handover", json!({}));
    let buyer = client.buyer();
    let later = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW + 100_000,
    };
    let closes = || {
        let sends = chain.sends();
        sends.iter().filter(|send| send.1 == "stream.close").count()
    };
    let body = json!({"model":MODEL});
    let mut request = Box::pin(buyer.request(&open, &body));
    let accepted = async { tls.accept(seller.accept().await.unwrap().0).await.unwrap() };
    let mut socket = tokio::select! {
        _ = &mut request => panic!("a silent seller ended the request"),
        socket = accepted => socket,
    };
    buyer.duties(&open, &later).await;
    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";
    let token = "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n";
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(token.as_bytes()).await.unwrap();
    let (_, answer, _) = within(request).await;
    assert!(matches!(answer, crate::Answer::Tokens(..)));
    buyer.duties(&open, &later).await;
    drop(answer);
    settle().await;
    buyer.duties(&open, &later).await;
    settle().await;
    assert_eq!(closes(), 0);
    drop(socket);
    within(async {
        while open.runs() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    buyer.duties(&open, &later).await;
    within(chain.sent(1)).await;
    assert_eq!(closes(), 1);
}

#[tokio::test]
async fn review_buyer_recovers_keyless_closure_after_an_empty_first_read() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let stream = observed_stream();
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    let mut compact = terms(&Keys::fresh(), &dear);
    compact[..64].copy_from_slice(&stream);
    publish_deployment(&chain, &compact, &dear.rates);
    chain.push(
        stream,
        "tee.stream.closing",
        json!({"requested_at":NOW - 1}),
    );
    chain
        .initial_empty
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let client = client(&chain, disk.path()).await;
    let sends = within(chain.sent(1)).await;
    assert_eq!((sends[0].0, sends[0].1.as_str()), (stream, "stream.close"));
    assert!(client.buyer().deals.lock().unwrap().is_empty());
    assert!(Kept::read(disk.path()).is_empty());
    drop(client);

    let restarted = self::client(&chain, disk.path()).await;
    for _ in 0..5 {
        restarted.buyer().read().await;
    }
    assert_eq!(chain.sends().len(), 1);
}

#[tokio::test]
async fn review_buyer_compact_deploy_cannot_be_kept_without_the_s1_opening() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let picked = info(&client, 2).await;
    let caller = client.clone();
    let buying = tokio::spawn(async move {
        caller
            .buy(
                MODEL,
                Selection::Direct(Box::new(picked)),
                Funding::Manual(minimum(&dear)),
            )
            .await
    });
    within(chain.sent(1)).await;
    let kept = Kept::read(disk.path()).remove(0);
    let dear = offer(2, 2_000_000, NOW - 10);
    publish_deployment(&chain, &terms(&kept.keys, &dear), &dear.rates);
    // Allow the Buyer to observe the finalized compact event. It cannot authorize use or
    // persist a resumable Stream while the S1 opening is unavailable.
    within(async {
        loop {
            client.buyer().read().await;
            if client
                .buyer()
                .marks
                .lock()
                .unwrap()
                .iter()
                .any(|(_, mark)| mark == "deployed")
            {
                break;
            }
        }
    })
    .await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(Kept::read(disk.path())[0].stream.is_none());
    buying.abort();
    let _ = buying.await;
}

#[test]
fn review_buyer_free_money_and_exposure_arithmetic_do_not_wrap() {
    let mut money = crate::Money::new(one_row([1_000_000; 3], 1), 50, &Fees::market());
    money.ready = true;
    money.balance = u128::MAX;
    assert_eq!(money.top_up(), None);
    money.balance = 0;
    money.open.extend([(1, u128::MAX), (2, 1)]);
    assert_eq!(money.top_up(), None);
}

/// G3, C10: a provider may answer up to `max_completion_tokens` instead of `max_tokens`, so the
/// client counts a body that sets it at the reserve without `max_tokens`, as the seller does.
#[tokio::test]
async fn c10_a_body_with_max_completion_tokens_counts_the_reserve_without_max_tokens() {
    let mut costs = Vec::new();
    for mut body in [
        json!({}),
        json!({"max_tokens":1,"max_completion_tokens":100}),
        json!({"max_completion_tokens":100}),
        json!({"max_tokens":1}),
        json!({"max_tokens":1,"max_completion_tokens":null}),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let client = client(&chain, disk.path()).await;
        let open = observed_deal(&client, disk.path(), "limits", &dear, DM);
        body["model"] = json!(MODEL);
        let (n, _, _) = client.buyer().request(&open, &body).await;
        costs.push(open.open.lock().unwrap()[&n]);
    }
    let (full, small) = (costs[0], costs[3]);
    assert!(small < full);
    assert_eq!(costs, [full, full, full, small, small]);
}

#[tokio::test]
async fn review_buyer_exhausted_number_cannot_dispatch_or_wrap() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "exhausted", DM, &dear);
    let open = client.buyer().deal("exhausted", MODEL).unwrap();
    open.kept.lock().unwrap().next = u64::MAX;
    let (n, _, _) = client.buyer().request(&open, &json!({"model":MODEL})).await;
    assert_eq!(n, 0);
    assert_eq!(open.next(), u64::MAX);
}

fn original_terms(keys: &Keys, offer: &Offer) -> tee_market_api::StreamTerms {
    use tee_market_api::{Address, Seller, StreamTerms};
    StreamTerms {
        flags: 0,
        model_hash: digest(MODEL),
        model_name: tee_market_api::ModelName::new(b"canonical").unwrap(),
        buyer_wallet: Address(WALLET),
        buyer_pubkey: keys.sign.verifying_key().to_bytes(),
        buyer_box_pubkey: keys.box_public,
        seller: Seller {
            wallet: Address(offer.seller_wallet),
            miner_pubkey: offer.miner_pubkey,
            tls_spki_sha256: offer.tls_spki_sha256,
            rates: offer.rates.clone(),
            provider: offer.provider.as_bytes().to_vec(),
        },
        commission_bp: 50,
        deal_money: 1,
        handover_backing: economics::deal_network_fee_for_rates(&offer.rates),
        protected: None,
        covered: None,
    }
}

fn signed_handover(stream: [u8; 64], keys: &Keys, seller: u8) -> Value {
    signed_handover_to("127.0.0.1:8701", stream, keys, seller)
}

fn signed_handover_to(at: &str, stream: [u8; 64], keys: &Keys, seller: u8) -> Value {
    use crate::{ChaCha20Poly1305, HkdfSha256, Kem, Serializable, X25519HkdfSha256};
    let to = <X25519HkdfSha256 as Kem>::sk_to_pk(&keys.box_secret);
    let info = crate::handover_info(&stream);
    let (enc, mut tx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
        &hpke::OpModeS::Base,
        &to,
        &info,
        &mut rand_core::OsRng,
    )
    .unwrap();
    let enc = enc.to_bytes();
    let ciphertext = tx.seal(at.as_bytes(), b"").unwrap();
    let sig = SigningKey::from_bytes(&[seller; 32]).sign(&Sha256::digest(
        [info.as_slice(), &enc, &ciphertext].concat(),
    ));
    json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),"miner_sig":hex::encode(sig.to_bytes())})
}

fn snapshot_state(from: &Path, to: &Path) {
    for file in std::fs::read_dir(from).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
    }
}

/// The disk of a process that ends inside `buy`: once its order went out, or before it has a nonce.
async fn crashed_buy(chain: &Arc<Recorder>, disk: &Path, sent: bool) {
    let running = tempfile::tempdir().unwrap();
    let client = client(chain, running.path()).await;
    let direct = Selection::Direct(Box::new(info(&client, 2).await));
    chain.hold.store(!sent, SeqCst);
    let mut buy = Box::pin(client.buy(MODEL, direct, Funding::Auto));
    let out = || !orders(chain).is_empty() || chain.held.load(SeqCst) > 0;
    within(async {
        while !out() {
            assert!(poll_once(buy.as_mut()).await.is_pending());
            tokio::task::yield_now().await;
        }
    })
    .await;
    let states: Vec<_> = client.sessions().unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].1, SessionState::Ordering);
    snapshot_state(running.path(), disk);
    chain.hold.store(false, SeqCst);
}

/// Waits until the session `id` has the `state`.
async fn until(client: &Client, id: &str, state: SessionState) {
    let mut now = client.session_state(id, MODEL).unwrap();
    let reached = async {
        while now != state {
            tokio::task::yield_now().await;
            now = client.session_state(id, MODEL).unwrap();
        }
    };
    let reached = tokio::time::timeout(std::time::Duration::from_secs(10), reached).await;
    assert!(reached.is_ok(), "{now:?} instead of {state:?}");
}

/// C6, C9, G11, W1: after a crash inside `buy` the state of its session tells when another purchase
/// is safe: neither before the chain is read nor while the order can still open a deal. An order
/// that never went out or never ran has ended, and the deal of one that ran is closing until its
/// end.
#[tokio::test]
async fn c9_the_state_of_a_session_tells_when_another_purchase_is_safe() {
    for case in ["no keys", "no nonce", "never ran", "opened"] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let sent = matches!(case, "never ran" | "opened");
        crashed_buy(&chain, disk.path(), sent).await;
        let kept = Kept::read(disk.path()).remove(0);
        if case == "no keys" {
            // The process ended between the two records of its order.
            kept.delete(disk.path());
        }
        chain.initial_empty.store(true, SeqCst);
        let client = client(&chain, disk.path()).await;
        let sessions = client.sessions().unwrap();
        if case == "no keys" {
            assert!(sessions.is_empty());
            assert_eq!(std::fs::read_dir(disk.path()).unwrap().count(), 0);
            continue;
        }
        assert_eq!(sessions.len(), 1, "{case}");
        let (session, state) = &sessions[0];
        let id = session.id();
        assert_eq!((id, session.model()), (kept.session.as_str(), MODEL));
        assert_eq!(*state, SessionState::Unread, "{case}");
        if sent {
            until(&client, id, SessionState::Ordering).await;
            for _ in 0..5 {
                client.buyer().read().await;
                tokio::task::yield_now().await;
            }
            let state = client.session_state(id, MODEL).unwrap();
            assert_eq!(state, SessionState::Ordering, "{case}");
        }
        if case == "never ran" {
            chain.unconsumed.lock().unwrap().insert(1);
        }
        if case == "opened" {
            let s1 = original_terms(&kept.keys, &dear);
            let (book, package) = (tee_market_api::Address(book()), [0x31; 32]);
            let stream = tee_market_api::k1::stream(&book, &package, 1, &s1).0;
            publish_deployment(
                &chain,
                &crate::compact_terms(stream, 1, &s1).unwrap(),
                &s1.seller.rates,
            );
            let closing = SessionState::Closing {
                stream,
                rates: dear.rates.clone(),
            };
            until(&client, id, closing.clone()).await;
            assert_eq!(within(chain.sent(2)).await[1].1, "stream.close");
            chain.push(
                stream,
                "tee.stream.closing",
                json!({"requested_at":NOW + 1200}),
            );
            until(&client, id, closing).await;
            let ended = json!({"stream":hex::encode(stream)});
            chain.push(self::book(), "tee.stream.ended", ended);
        }
        until(&client, id, SessionState::Ended).await;
        assert!(client.sessions().unwrap().is_empty(), "{case}");
        assert!(Kept::read(disk.path()).is_empty(), "{case}");
        assert_eq!(orders(&chain).len(), usize::from(sent), "{case}");
    }
}

/// C9: an order without a deal loses its keys before the record that names it, so a process that ends
/// between the two leaves nothing that stays `Ordering`. Here that record cannot be changed, which
/// ends the process's work there.
#[tokio::test]
async fn c9_an_order_without_a_deal_loses_its_keys_before_its_record() {
    for case in ["refused", "refused after a cancel", "no nonce", "restarted"] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        if case == "restarted" {
            crashed_buy(&chain, disk.path(), true).await;
        }
        let running = Arc::new(client(&chain, disk.path()).await);
        chain.hold.store(case == "no nonce", SeqCst);
        let direct = Selection::Direct(Box::new(info(&running, 2).await));
        let buy = tokio::spawn({
            let running = running.clone();
            async move {
                match case {
                    "restarted" => std::future::pending().await,
                    _ => running.buy(MODEL, direct, Funding::Auto).await,
                }
            }
        });
        within(async {
            while orders(&chain).is_empty() && chain.held.load(SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        if case == "refused after a cancel" {
            buy.abort();
            while !buy.is_finished() {
                tokio::task::yield_now().await;
            }
        }
        let files = std::fs::read_dir(disk.path()).unwrap();
        let mut files = files.map(|file| file.unwrap().path());
        let record = files.find(|path| path.extension().is_some_and(|e| e == "purchase"));
        let record = record.unwrap();
        let named = std::fs::read(&record).unwrap();
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        match case {
            "no nonce" => buy.abort(),
            "restarted" => assert!(chain.unconsumed.lock().unwrap().insert(1)),
            _ => {
                let to = hex::encode(book());
                chain.push(
                    WALLET,
                    "tee.call.failed",
                    json!({"nonce":1,"to":to,"status":5}),
                );
            }
        }
        within(async {
            while !Kept::read(disk.path()).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        std::fs::remove_dir(&record).unwrap();
        std::fs::write(&record, named).unwrap();
        let next = tempfile::tempdir().unwrap();
        snapshot_state(disk.path(), next.path());
        // The work of the ended process: it holds poisoned locks.
        std::mem::forget(running);
        chain.hold.store(false, SeqCst);
        let client = client(&chain, next.path()).await;
        assert!(client.sessions().unwrap().is_empty(), "{case}");
        assert_eq!(client.buyer().purchases.lock().unwrap().len(), 0, "{case}");
    }
}

/// X1, G8: an open session shows its deal, its prices and, by the last balance read, the money that
/// no request without an outcome needs, also a manually funded one, which still gets no top-up.
#[tokio::test]
async fn c10_the_state_of_an_open_session_has_its_free_money() {
    for purchase in [None, AA, DM] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let client = client(&chain, disk.path()).await;
        deal(&client, &chain, disk.path(), "open", purchase, &dear);
        let open = |free| SessionState::Open {
            stream: STREAM,
            rates: dear.rates.clone(),
            free,
        };
        let handle = client.session("open", MODEL).unwrap();
        assert_eq!(client.sessions().unwrap(), [(handle, open(None))]);
        let free = 1 << 64;
        *chain.balance.lock().unwrap() = Some(economics::invoice_keep() + free);
        until(&client, "open", open(Some(free))).await;
        let deal = client.buyer().deal("open", MODEL).unwrap();
        let (n, _, _) = client.buyer().request(&deal, &json!({"model":MODEL})).await;
        assert_eq!(n, 1);
        let cost = deal.open.lock().unwrap()[&1];
        assert!(cost > 0);
        let state = client.session_state("open", MODEL).unwrap();
        assert_eq!(state, open(Some(free - cost)));
        *chain.balance.lock().unwrap() = Some(economics::invoice_keep());
        if purchase == DM {
            until(&client, "open", open(Some(0))).await;
            assert!(chain.sends().is_empty());
        }
        assert_eq!(
            client.session_state("other", MODEL).unwrap(),
            SessionState::Ended
        );
    }
}

/// C9, C11: the client reads the Book of a record also when the deal has ended before its start, so
/// it knows what the deal paid for the request.
#[tokio::test]
async fn c9_a_record_brings_the_book_of_an_ended_deal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    deal(&running, &chain, disk.path(), "dm", DM, &dear);
    let session = running.session("dm", MODEL).unwrap();
    let body = json!({"model":MODEL,"messages":[]});
    let call = running.chat_with_id("own", body, Some(&session)).await;
    let request = Request {
        stream: STREAM,
        n: 1,
    };
    assert_eq!(call.err(), Some(Error::NoAnswer(Some(request))));
    let stream = hex::encode(STREAM);
    let closed = json!({"stream":stream,"n":1,"status":1,"code":200,"input":9,"cached":2,"output":4,"write_short":3,"write_long":1,
        "amount":"7","commission":"1"});
    chain.push(book(), "tee.request.closed", closed);
    chain.push(book(), "tee.stream.ended", json!({ "stream": stream }));
    within(async {
        while !Kept::read(disk.path()).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    running.shutdown();
    let events = chain.events.lock().unwrap().clone();
    let chain = Arc::new(Recorder {
        scoped: true,
        events: Mutex::new(events),
        ..Recorder::default()
    });
    // 600d0ba6: absent linked history can hide a paid result. Ending the
    // deal proves no further settlement is possible, not a zero charge.
    {
        let mut incomplete = chain.events.lock().unwrap().clone();
        let report = incomplete
            .iter_mut()
            .find(|e| e.name == "tee.request.closed")
            .unwrap();
        report.data = json!({"stream":stream,"count":1,"report_hash":hex::encode([8;32]),"amount":"7","commission":"1"});
        let partial = Arc::new(Recorder {
            scoped: true,
            events: Mutex::new(incomplete),
            ..Recorder::default()
        });
        let reader = client(&partial, disk.path()).await;
        let record = reader.records().unwrap().remove(0);
        assert_eq!((record.certified, record.paid), (None, None));
        reader.shutdown();
    }
    // 3.1: without its result a request of an ended deal cost nothing, but not when the view says that
    // it lacks a part of the deal's history.
    for (missing, paid) in [(false, Some(0)), (true, None)] {
        let mut events = chain.events.lock().unwrap().clone();
        events.retain(|event| event.name != "tee.request.closed");
        let ended = events.iter_mut().find(|e| e.name == "tee.stream.ended");
        ended.unwrap().data["incomplete"] = json!(missing);
        let partial = Arc::new(Recorder {
            scoped: true,
            events: Mutex::new(events),
            ..Recorder::default()
        });
        let reader = client(&partial, disk.path()).await;
        assert_eq!(reader.records().unwrap().remove(0).paid, paid);
        reader.shutdown();
    }
    let client = client(&chain, disk.path()).await;
    let record = client.records().unwrap().remove(0);
    assert_eq!((record.id.as_str(), record.request), ("own", request));
    assert_eq!(record.usage, RecordedUsage::Lost);
    assert_eq!(
        (record.certified, record.paid),
        (Some([9, 2, 4, 3, 1]), Some(8))
    );
}

/// C11: one walk over the view gives each deal the events of its Stream and those that its Book names it
/// in, as a walk for this deal alone does, and none of another account that names it.
#[test]
fn c11_one_walk_gives_each_deal_its_own_events() {
    let deals = [(STREAM, book()), ([0x25; 64], [0x26; 64])];
    let mut view = View::default();
    for source in [STREAM, [0x25; 64], book(), [0x26; 64], WALLET] {
        for named in [Some(STREAM), Some([0x25; 64]), Some([7; 64]), None] {
            view.events.push(Event {
                chain_order: String::new(),
                id: vec![view.events.len() as u8],
                source,
                name: "tee.request.closed".into(),
                data: json!({"stream":named.map(hex::encode)}),
                block_time: NOW,
            });
        }
    }
    let all = view.of_deals(deals);
    for (stream, book) in deals {
        let own = view.of_deal(book, stream).map(|event| &event.id);
        let walked = all[&stream].iter().map(|event| &event.id);
        assert_eq!(walked.count(), 5);
        assert!(all[&stream].iter().map(|event| &event.id).eq(own));
    }
}

/// Two threads of one application take over the same records: one that is acknowledged after the other
/// thread has listed it still had its usage there, and never comes back as `Lost`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c9_an_acknowledged_record_does_not_come_back_without_its_usage() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let of = |n| Request { stream: STREAM, n };
    for _ in 0..20 {
        for n in 1..=200 {
            let record = json!({"id":"own","book":hex::encode(book())});
            let path = format!("{}-{n}.record", hex::encode(STREAM));
            let kept = format!("{record}\n[{n},{{\"prompt_tokens\":9}}]");
            std::fs::write(disk.path().join(path), kept).unwrap();
        }
        let other = std::thread::spawn({
            let client = client.clone();
            move || (1..=200).for_each(|n| client.acknowledge(&of(n)).unwrap())
        });
        while !other.is_finished() {
            for record in client.records().unwrap() {
                let usage = &record.usage;
                assert!(matches!(usage, RecordedUsage::Kept(_)), "{record:?}");
            }
        }
        other.join().unwrap();
        assert!(client.records().unwrap().is_empty());
    }
}

/// W5: an order and a funding that the wallet does not hold enough for say so with both amounts, also
/// the order of a call; a send that fails for another reason does not. Nothing went out, so the next
/// try is free.
#[tokio::test]
async fn w5_a_wallet_without_enough_money_is_another_error_than_a_failed_send() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let money = minimum(&dear);
    let buy = || {
        let direct = Selection::Direct(Box::new(selected.clone()));
        client.buy(MODEL, direct, Funding::Manual(money))
    };
    let call = || client.chat(json!({"model":MODEL,"messages":[]}), None);
    deal(&client, &chain, disk.path(), "dm", DM, &dear);
    let session = client.session("dm", MODEL).unwrap();
    chain.refuses.store(true, SeqCst);
    for wallet in [None, Some(u128::MAX)] {
        *chain.wallet.lock().unwrap() = wallet;
        assert_eq!(buy().await, Err(Error::Failed));
        assert_eq!(client.fund(&session, 5).await, Err(Error::Failed));
        assert_eq!(call().await.err(), Some(Error::NoAnswer(None)));
    }
    *chain.wallet.lock().unwrap() = Some(3);
    let short = |needed| Error::NoFunds { needed, balance: 3 };
    assert_eq!(buy().await, Err(short(money + order_funding())));
    assert_eq!(
        client.fund(&session, 5).await,
        Err(short(5 + next_funding()))
    );
    let error = call().await.err();
    assert!(
        matches!(error, Some(Error::NoFunds { balance: 3, .. })),
        "{error:?}"
    );
    assert!(chain.sends().is_empty());
    assert_eq!(Kept::read(disk.path()).len(), 1);

    chain.refuses.store(false, SeqCst);
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, 5).await })
    };
    assert_eq!(within(chain.sent(1)).await[0].3, 5 + next_funding());
    funding.abort();
}

#[tokio::test]
async fn implicit_chat_waits_for_startup_session_recovery() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let failed = failed_deployment(&chain, &cheap);
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(&failed[..64])}),
    );
    // A Stream of the Book other than the failed one.
    let mut live = observed_stream();
    live[63] ^= 1;
    let kept = Kept {
        keys: Keys::fresh(),
        session: "startup".into(),
        model: MODEL.into(),
        stream: Some(live),
        next: 1,
        exposure: Default::default(),
        purchase: None,
        topped: None,
    };
    kept.write(disk.path());
    publish_deployment(
        &chain,
        &crate::compact_terms(live, 2, &original_terms(&kept.keys, &dear)).unwrap(),
        &dear.rates,
    );
    chain.push(
        live,
        "tee.stream.handover",
        signed_handover(live, &kept.keys, 2),
    );
    chain.initial_empty.store(true, SeqCst);
    chain.hold_account.store(true, SeqCst);
    let running = client(&chain, disk.path()).await;
    within(chain.account_started.notified()).await;
    let chat = running.chat(
        json!({"model":MODEL,"session_id":"startup","messages":[]}),
        None,
    );
    tokio::pin!(chat);
    assert!(poll_once(chat.as_mut()).await.is_pending());
    assert!(
        orders(&chain).is_empty(),
        "chat paid for an order during recovery"
    );
    chain.release_account.notify_one();
    within(async {
        while running.buyer().deal("startup", MODEL).is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(orders(&chain).is_empty());
}

/// P19, B4: the buyer's orders over the client's own sends. The node's refusal moves the purchase
/// to the next offer. After a lost answer no other order goes out, although an offer is left, and
/// the deal of the order is taken when the Book opens it.
#[tokio::test]
async fn p19_a_lost_answer_of_an_own_send_orders_nothing_again() {
    use client_node::{node, refused, Answer};
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let offers = [1, 2, 3].map(|seller| offer(seller, 1_000, NOW - 10));
    store(&chain, &offers[1]);
    store(&chain, &offers[2]);
    let (url, served) = node(vec![refused("MESSAGE_REJECTED"), Answer::Lost]);
    let mut settings = client_node::settings(vec![url]);
    let (address, account) = fixture::active(&settings, [7; 32]);
    let server = Arc::new(Mutex::new((std::time::Duration::ZERO, 200, account)));
    let (origin, root) =
        block_manager::block_manager(Vec::new(), json!([]), Arc::new(true.into()), server).await;
    settings.block_managers = vec![origin];
    settings.roots = vec![root];
    let native = tee_seller::network::NetworkChain::client(settings, &[], &[])
        .unwrap()
        .with_wallet(address);
    *chain.network.lock().unwrap() = Some(Arc::new(native));
    let running = Arc::new(client(&chain, disk.path()).await);
    let buying = {
        let running = running.clone();
        tokio::spawn(async move { running.buy(MODEL, Selection::Auto, Funding::Auto).await })
    };
    let served = tokio::task::spawn_blocking(|| served.join().unwrap());
    let posts = within(served).await.unwrap();
    assert_ne!(posts[0].1, posts[1].1);
    for _ in 0..3 {
        running.buyer().read().await;
        tokio::task::yield_now().await;
    }
    let sent = orders(&chain);
    assert_eq!(sent.len(), 2);
    let sellers = [ordered(&sent[0].2).0[0], ordered(&sent[1].2).0[0]];
    assert_ne!(sellers[0], sellers[1]);

    let kept = Kept::read(disk.path()).remove(0);
    let s1 = original_terms(&kept.keys, &offers[usize::from(sellers[1]) - 1]);
    let package = [0x31; 32];
    let stream = tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
    *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 1, &s1).unwrap(),
        &s1.seller.rates,
    );
    let taken = || {
        Kept::read(disk.path())
            .iter()
            .any(|kept| kept.stream == Some(stream))
    };
    within(async {
        while !taken() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(orders(&chain).len(), 2);
    buying.abort();
}

#[tokio::test]
async fn restart_closes_order_that_crashed_before_handover() {
    let disk = tempfile::tempdir().unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let buyer = running.buyer().clone();
    let key = ("crashed".into(), MODEL.into());
    let call = buyer.order(&key, &dear);
    tokio::pin!(call);
    within(async {
        tokio::select! {
            _ = &mut call => panic!("the order returned before deployment"),
            () = wait_orders(&chain, 1) => {}
        }
    })
    .await;
    let kept = Kept::read(disk.path()).remove(0);
    let s1 = original_terms(&kept.keys, &dear);
    let package = [0x31; 32];
    let stream = tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
    *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 1, &s1).unwrap(),
        &s1.seller.rates,
    );
    within(async {
        tokio::select! {
            _ = &mut call => panic!("the order returned before handover"),
            () = async {
                while !Kept::read(disk.path()).iter().any(|kept| kept.stream == Some(stream)) {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
    })
    .await;
    // Capture the process image before any cancellation destructor can run.
    snapshot_state(disk.path(), snapshot.path());
    running.shutdown();
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 2),
    );
    let recovered = client(&chain, snapshot.path()).await;
    assert!(recovered.buyer().deal("crashed", MODEL).is_none());
    assert_eq!(within(chain.sent(2)).await[1].1, "stream.close");
}

#[tokio::test]
async fn restart_closes_cancelled_order_with_late_handover_and_skips_its_offer() {
    let disk = tempfile::tempdir().unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let running = client(&chain, disk.path()).await;
    running.sort(Some(crate::Sort::Price));
    let body = json!({"model":MODEL, "messages":[], "session_id":"abandoned"});
    let (stream, kept) = {
        let call = running.chat(body.clone(), None);
        tokio::pin!(call);
        within(async {
            tokio::select! {
                _ = &mut call => panic!("the order resolved before deployment"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
        assert_eq!(ordered(&orders(&chain)[0].2).0, cheap.seller_wallet);
        let kept = Kept::read(disk.path()).remove(0);
        let s1 = original_terms(&kept.keys, &cheap);
        let package = [0x31; 32];
        let stream =
            tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
        *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
        publish_deployment(
            &chain,
            &crate::compact_terms(stream, 1, &s1).unwrap(),
            &s1.seller.rates,
        );
        within(async {
            tokio::select! {
                _ = &mut call => panic!("the order resolved before handover"),
                () = async {
                    while !Kept::read(disk.path()).iter().any(|kept| kept.stream == Some(stream)) {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
        })
        .await;
        (stream, kept)
    };
    snapshot_state(disk.path(), snapshot.path());
    running.shutdown();
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 1),
    );

    let recovered = client(&chain, snapshot.path()).await;
    recovered.sort(Some(crate::Sort::Price));
    assert!(recovered.buyer().deal("abandoned", MODEL).is_none());
    assert!(chain
        .sends()
        .iter()
        .any(|entry| entry.0 == stream && entry.1 == "stream.close"));
    let next = recovered.chat(body, None);
    tokio::pin!(next);
    within(async {
        tokio::select! {
            _ = &mut next => panic!("the session did not choose another offer"),
            () = wait_orders(&chain, 2) => {}
        }
    })
    .await;
    assert_eq!(ordered(&orders(&chain)[1].2).0, dear.seller_wallet);
}

#[tokio::test]
async fn closed_replacement() {
    let disk = tempfile::tempdir().unwrap();
    let authorized = tempfile::tempdir().unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let running = Arc::new(client(&chain, disk.path()).await);
    deal(&running, &chain, disk.path(), "moving", AA, &dear);
    let handle = running.session("moving", MODEL).unwrap();
    let caller = running.clone();
    let moving_handle = handle.clone();
    let call = tokio::spawn(async move {
        caller
            .chat(json!({"model":MODEL, "messages":[]}), Some(&moving_handle))
            .await
    });
    wait_orders(&chain, 1).await;
    let kept = Kept::read(disk.path())
        .into_iter()
        .find(|kept| kept.keys.sign.verifying_key().to_bytes() == orders(&chain)[0].2[100..132])
        .unwrap();
    let s1 = original_terms(&kept.keys, &cheap);
    let package = [0x31; 32];
    let stream = tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 2, &s1).0;
    *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 2, &s1).unwrap(),
        &s1.seller.rates,
    );
    within(async {
        while !Kept::read(disk.path())
            .iter()
            .any(|kept| kept.stream == Some(stream))
        {
            tokio::task::yield_now().await;
        }
    })
    .await;
    snapshot_state(disk.path(), authorized.path());
    running.close(&handle).unwrap();
    assert!(running.session("moving", MODEL).is_none());
    snapshot_state(disk.path(), snapshot.path());
    call.abort();
    let _ = call.await;
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 1),
    );
    let permitted = client(&chain, authorized.path()).await;
    assert_eq!(
        permitted.buyer().deal("moving", MODEL).unwrap().deal.stream,
        stream
    );
    permitted.shutdown();
    let restarted = client(&chain, snapshot.path()).await;
    assert!(restarted.session("moving", MODEL).is_none());
}

#[tokio::test]
async fn auto_resume_between_streams() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    deal(&running, &chain, disk.path(), "ended", AA, &dear);
    let handle = running.session("ended", MODEL).unwrap();
    let deal = running.buyer().deal("ended", MODEL).unwrap();
    chain.push(
        book(),
        "tee.stream.ended",
        json!({"stream":hex::encode(STREAM),"handover":1}),
    );
    let view = running.buyer().read().await;
    running.buyer().duties(&deal, &view).await;
    assert!(running.session("ended", MODEL).is_some());
    running.shutdown();

    let restarted = Arc::new(client(&chain, disk.path()).await);
    assert_eq!(restarted.session("ended", MODEL), Some(handle.clone()));
    let caller = restarted.clone();
    let next = handle.clone();
    let call = tokio::spawn(async move {
        caller
            .chat(json!({"model":MODEL, "messages":[]}), Some(&next))
            .await
    });
    wait_orders(&chain, 1).await;
    let pending = tempfile::tempdir().unwrap();
    snapshot_state(disk.path(), pending.path());
    call.abort();
    let _ = call.await;
    let recovered = client(&chain, pending.path()).await;
    assert_eq!(recovered.session("ended", MODEL), Some(handle.clone()));
    assert_eq!(
        within(recovered.chat(json!({"model":MODEL,"messages":[]}), Some(&handle)))
            .await
            .err(),
        Some(Error::NoAnswer(None))
    );
    assert_eq!(
        within(recovered.chat(
            json!({"model":MODEL,"messages":[],"session_id":"ended"}),
            None
        ))
        .await
        .err(),
        Some(Error::NoAnswer(None))
    );
    assert_eq!(orders(&chain).len(), 1);
}

fn close_record(disk: &Path) -> Vec<u8> {
    std::fs::read(crate::Closing::file(disk, observed_stream())).unwrap()
}

#[tokio::test]
async fn restarted_purchase_releases_only_its_original_order_refusal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = Arc::new(client(&chain, disk.path()).await);
    deal(&running, &chain, disk.path(), "refused", AA, &dear);
    let handle = running.session("refused", MODEL).unwrap();
    let open = running.buyer().deal("refused", MODEL).unwrap();
    chain.push(
        book(),
        "tee.stream.ended",
        json!({"stream":hex::encode(STREAM),"handover":1}),
    );
    running
        .buyer()
        .duties(&open, running.buyer().read().await.as_ref())
        .await;
    let body = json!({"model":MODEL,"messages":[]});
    let call = {
        let (running, handle, body) = (running.clone(), handle.clone(), body.clone());
        tokio::spawn(async move { running.chat(body, Some(&handle)).await })
    };
    wait_orders(&chain, 1).await;
    let sign = orders(&chain)[0].2[100..132].try_into().unwrap();
    let snapshot = tempfile::tempdir().unwrap();
    snapshot_state(disk.path(), snapshot.path());
    call.abort();
    let _ = call.await;
    drop(running);

    let failure = |target, nonce| json!({"to":hex::encode(target),"nonce":nonce,"status":tee_market_api::status::CLOSED});
    chain.push(WALLET, "tee.call.failed", failure([9; 64], 1));
    chain.push(WALLET, "tee.call.failed", failure(book(), 2));
    let restarted = client(&chain, snapshot.path()).await;
    assert_eq!(
        within(restarted.chat(body.clone(), Some(&handle)))
            .await
            .err(),
        Some(Error::NoAnswer(None))
    );
    assert!(Kept::file_of(snapshot.path(), &sign).exists());
    assert_eq!(orders(&chain).len(), 1);

    chain.push(WALLET, "tee.call.failed", failure(book(), 1));
    let buyer = restarted.buyer();
    buyer.recover(buyer.read().await.as_ref()).await;
    assert!(!Kept::file_of(snapshot.path(), &sign).exists());
    within(async {
        tokio::select! {
            outcome = restarted.chat(body, Some(&handle)) => {
                panic!("successor did not order after its native refusal: {:?}", outcome.err());
            }
            () = wait_orders(&chain, 2) => {}
        }
    })
    .await;
}

#[tokio::test]
async fn manual_purchase_terminates_without_a_handover() {
    for ended in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, cheap, _) = chain();
        let running = Arc::new(client(&chain, disk.path()).await);
        let selection = Selection::Direct(Box::new(info(&running, 1).await));
        let amount = minimum(&cheap);
        let buying = {
            let running = running.clone();
            tokio::spawn(
                async move { running.buy(MODEL, selection, Funding::Manual(amount)).await },
            )
        };
        wait_orders(&chain, 1).await;
        let kept = Kept::read(disk.path()).pop().unwrap();
        let mut s1 = original_terms(&kept.keys, &cheap);
        s1.deal_money = amount;
        let package = [0x31; 32];
        let stream =
            tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
        *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
        publish_deployment(
            &chain,
            &crate::compact_terms(stream, 1, &s1).unwrap(),
            &s1.seller.rates,
        );
        within(async {
            while Kept::read(disk.path())[0].stream != Some(stream) {
                tokio::task::yield_now().await;
            }
        })
        .await;
        if ended {
            chain.push(
                book(),
                "tee.stream.ended",
                json!({"stream":hex::encode(stream),"handover":0}),
            );
        } else {
            chain.push(
                stream,
                "tee.stream.closing",
                json!({"requested_at":NOW + 10}),
            );
        }
        assert_eq!(within(buying).await.unwrap(), Err(Error::Failed));
        assert_eq!(orders(&chain).len(), 1);
    }
}

#[tokio::test]
async fn late_close_after_shutdown() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.delayed_nonce.lock().unwrap() = Some(1);
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "closing", &dear, DM);
    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    running.shutdown();
    publish_deployment(&chain, &open.terms, &open.rates);
    chain.push(
        observed_stream(),
        "tee.stream.closing",
        json!({"requested_at":NOW - 1}),
    );

    let restarted = client(&chain, disk.path()).await;
    within(chain.sent(2)).await;
    let second = close_record(disk.path());
    chain.release_send.notify_one();
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(close_record(disk.path()), second);
    restarted.shutdown();
    let _restarted = client(&chain, disk.path()).await;
    assert_eq!(chain.sends().len(), 2);
}

#[tokio::test]
async fn funding_recovery_distinguishes_before_and_after_nonce_allocation() {
    use std::sync::atomic::Ordering::SeqCst;
    for allocated in [false, true] {
        let disk = tempfile::tempdir().unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let running = client(&chain, disk.path()).await;
        let open = observed_deal(&running, disk.path(), "pending-funding", &dear, DM);
        publish_deployment(&chain, &open.terms, &open.rates);
        chain.push(
            open.deal.stream,
            "tee.stream.handover",
            signed_handover(open.deal.stream, &open.deal.keys, 2),
        );
        let handle = running.session("pending-funding", MODEL).unwrap();
        chain.hold.store(!allocated, SeqCst);
        *chain.delayed_nonce.lock().unwrap() = allocated.then_some(1);
        {
            let pending = running.fund(&handle, 1);
            tokio::pin!(pending);
            within(async {
                tokio::select! {
                    _ = &mut pending => panic!("the funding send returned"),
                    () = async {
                        while if allocated {chain.sends().is_empty()} else {chain.held.load(SeqCst) == 0} {
                            tokio::task::yield_now().await;
                        }
                    } => {}
                }
            }).await;
            snapshot_state(disk.path(), snapshot.path());
        }
        running.shutdown();
        chain.hold.store(false, SeqCst);
        *chain.delayed_nonce.lock().unwrap() = None;
        if allocated {
            chain.push(
                WALLET,
                "tee.call.failed",
                json!({"nonce":1,"to":hex::encode(book()),"status":1}),
            );
        }
        let restarted = client(&chain, snapshot.path()).await;
        let buyer = restarted.buyer();
        let view = buyer.read().await;
        let open = buyer.deal("pending-funding", MODEL).unwrap();
        buyer.duties(&open, &view).await;
        assert_eq!(open.kept.lock().unwrap().topped, None);
    }
}

#[tokio::test]
async fn cancelled_funding_without_a_nonce_does_not_block_the_next_one() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "cancelled-funding", &dear, DM);
    publish_deployment(&chain, &open.terms, &open.rates);
    let handle = running.session("cancelled-funding", MODEL).unwrap();
    chain.hold.store(true, SeqCst);
    {
        let pending = running.fund(&handle, 1);
        tokio::pin!(pending);
        within(async {
            tokio::select! {
                _ = &mut pending => panic!("the funding send returned"),
                () = async {
                    while chain.held.load(SeqCst) == 0 {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
        })
        .await;
    }
    chain.hold.store(false, SeqCst);
    let again = running.fund(&handle, 1);
    tokio::pin!(again);
    within(async {
        tokio::select! {
            result = &mut again => panic!("the second funding was not sent: {result:?}"),
            sends = chain.sent(1) => assert_eq!(sends[0].1, "market.next"),
        }
    })
    .await;
}

/// Lets the background work of the client run for a while.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// W1, P19: with a Wallet that reports no nonce, a cancelled or restarted `next` may have gone
/// out, so no second one is sent.
#[tokio::test]
async fn wallet_without_nonces_keeps_a_cancelled_funding_unresolved() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let plain: Arc<dyn Wallet> = Arc::new(Plain(chain.clone()));
    let running = start(plain.clone(), disk.path()).await;
    let open = observed_deal(&running, disk.path(), "plain-funding", &dear, DM);
    publish_deployment(&chain, &open.terms, &open.rates);
    chain.push(
        open.deal.stream,
        "tee.stream.handover",
        signed_handover(open.deal.stream, &open.deal.keys, 2),
    );
    let handle = running.session("plain-funding", MODEL).unwrap();
    *chain.delayed_nonce.lock().unwrap() = Some(1);
    {
        let pending = running.fund(&handle, 1);
        tokio::pin!(pending);
        within(async {
            tokio::select! {
                _ = &mut pending => panic!("the funding send returned"),
                _ = chain.sent(1) => {}
            }
        })
        .await;
    }
    assert_eq!(within(running.fund(&handle, 1)).await, Err(Error::Pending));
    running.shutdown();
    let restarted = start(plain, disk.path()).await;
    let handle = restarted.session("plain-funding", MODEL).unwrap();
    assert_eq!(
        within(restarted.fund(&handle, 1)).await,
        Err(Error::Pending)
    );
    assert_eq!(chain.sends().len(), 1);
}

/// W1, P19, C2: with a Wallet that reports no nonce, a cancelled implicit order may still deploy,
/// so its keys stay and the session orders nothing else, also after a restart.
#[tokio::test]
async fn wallet_without_nonces_keeps_a_cancelled_implicit_order() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let plain: Arc<dyn Wallet> = Arc::new(Plain(chain.clone()));
    let running = start(plain.clone(), disk.path()).await;
    let body = json!({"model":MODEL, "messages":[], "session_id":"plain-order"});
    *chain.delayed_nonce.lock().unwrap() = Some(1);
    {
        let first = running.chat(body.clone(), None);
        tokio::pin!(first);
        within(async {
            tokio::select! {
                _ = &mut first => panic!("the order returned"),
                () = wait_orders(&chain, 1) => {}
            }
        })
        .await;
    }
    settle().await;
    assert_eq!(Kept::read(disk.path()).len(), 1);
    running.shutdown();
    let restarted = start(plain, disk.path()).await;
    settle().await;
    assert_eq!(Kept::read(disk.path()).len(), 1);
    let chat = restarted.chat(body, None);
    tokio::pin!(chat);
    for _ in 0..100 {
        assert!(poll_once(chat.as_mut()).await.is_pending());
        tokio::task::yield_now().await;
    }
    assert_eq!(orders(&chain).len(), 1);
}

/// W1, P19: with a Wallet that reports no nonce, a sent `close` is not sent again after a restart.
#[tokio::test]
async fn wallet_without_nonces_does_not_resend_a_close_after_restart() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let plain: Arc<dyn Wallet> = Arc::new(Plain(chain.clone()));
    let running = start(plain.clone(), disk.path()).await;
    let open = observed_deal(&running, disk.path(), "plain-closing", &dear, DM);
    running
        .close(&running.session("plain-closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    settle().await;
    running.shutdown();
    publish_deployment(&chain, &open.terms, &open.rates);
    let _restarted = start(plain, disk.path()).await;
    settle().await;
    assert_eq!(chain.sends().len(), 1);
}

#[tokio::test]
async fn close_reservation_without_a_nonce_is_sent_after_restart() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    chain.hold.store(true, SeqCst);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "closing", &dear, DM);
    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(async {
        while chain.held.load(SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    running.shutdown();
    chain.hold.store(false, SeqCst);
    publish_deployment(&chain, &open.terms, &open.rates);
    let _restarted = client(&chain, disk.path()).await;
    let sends = within(chain.sent(1)).await;
    assert_eq!(
        (sends[0].0, sends[0].1.as_str()),
        (observed_stream(), "stream.close")
    );
}

#[tokio::test]
async fn reclaim_reservation_without_a_nonce_is_sent_after_restart() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    failed_deployment(&chain, &dear);
    let stream = observed_stream();
    let running = client(&chain, disk.path()).await;
    assert_eq!(chain.sends()[0].1, "stream.close");
    chain.hold.store(true, SeqCst);
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(stream)}),
    );
    within(async {
        while chain.held.load(SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    running.shutdown();
    chain.hold.store(false, SeqCst);
    let _restarted = client(&chain, disk.path()).await;
    let sends = within(chain.sent(2)).await;
    assert_eq!(
        (sends[1].0, sends[1].1.as_str()),
        (book(), "market.reclaim")
    );
}

#[tokio::test]
async fn late_funding_after_shutdown_cannot_overwrite_the_successor() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.delayed_nonce.lock().unwrap() = Some(1);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "funding", &dear, AA);
    let stream = open.deal.stream;
    publish_deployment(&chain, &open.terms, &open.rates);
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &open.deal.keys, 2),
    );
    chain.push(stream, "tee.stream.funded", json!({}));
    let buyer = running.buyer().clone();
    let view = buyer.read().await;
    *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
    let mut old = std::pin::pin!(buyer.duties(&open, &view));
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(old.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(chain.sends().len(), 1);
    running.shutdown();

    chain.push(stream, "tee.stream.funded", json!({}));
    let restarted = client(&chain, disk.path()).await;
    within(chain.sent(2)).await;
    assert_eq!(Kept::read(disk.path())[0].topped, Some((2, Some(2))));
    chain.release_send.notify_one();
    within(old).await;
    restarted.shutdown();

    let restarted = client(&chain, disk.path()).await;
    let recovered = restarted.buyer().deal("funding", MODEL).unwrap();
    let view = restarted.buyer().read().await;
    restarted.buyer().duties(&recovered, &view).await;
    assert_eq!(chain.sends().len(), 2);
    assert_eq!(Kept::read(disk.path())[0].topped, Some((2, Some(2))));
}

#[tokio::test]
async fn implicit_order_does_not_top_up_before_handover() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let buyer = running.buyer().clone();
    let key = ("unhanded".into(), MODEL.into());
    let purchase = tokio::spawn({
        let buyer = buyer.clone();
        let key = key.clone();
        async move { buyer.order(&key, &dear).await }
    });
    wait_orders(&chain, 1).await;
    let kept = Kept::read(disk.path()).remove(0);
    let s1 = original_terms(&kept.keys, &offer(2, 2_000_000, NOW - 10));
    let package = [0x31; 32];
    let stream = tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
    *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 1, &s1).unwrap(),
        &s1.seller.rates,
    );
    chain.push(stream, "tee.stream.funded", json!({}));
    let open = within(async {
        loop {
            let open = buyer.deals.lock().unwrap().first().cloned();
            if let Some(open) = open.filter(|open| open.kept.lock().unwrap().stream == Some(stream))
            {
                break open;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
    buyer.duties(&open, buyer.read().await.as_ref()).await;
    assert_eq!(chain.sends().len(), 1, "funded before a valid handover");
    assert_eq!(open.topped.lock().unwrap().as_ref(), None);

    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 2),
    );
    let ready = within(purchase).await.unwrap().unwrap();
    buyer.sessions.lock().unwrap().insert(key, ready.clone());
    buyer.duties(&ready, buyer.read().await.as_ref()).await;
    assert_eq!(within(chain.sent(2)).await[1].1, "market.next");
}

/// Market C2, T §10.11: the deal is ready only once its handover, verified under the miner key,
/// opens to an ASCII `<host>:<port>` endpoint. A correctly signed handover whose ciphertext the
/// buyer cannot open, or whose opened address is not such an endpoint, readies nothing and
/// gives no endpoint for a prompt; the next usable handover readies the deal.
#[tokio::test]
async fn an_unusable_handover_opening_withholds_the_deal() {
    use crate::{ChaCha20Poly1305, HkdfSha256, Kem, Serializable, X25519HkdfSha256};
    use std::sync::atomic::Ordering::SeqCst;
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let buyer = running.buyer().clone();
    let key = ("unusable".into(), MODEL.into());
    let purchase = tokio::spawn({
        let buyer = buyer.clone();
        let key = key.clone();
        async move { buyer.order(&key, &dear).await }
    });
    wait_orders(&chain, 1).await;
    let kept = Kept::read(disk.path()).remove(0);
    let s1 = original_terms(&kept.keys, &offer(2, 2_000_000, NOW - 10));
    let package = [0x31; 32];
    let stream = tee_market_api::k1::stream(&tee_market_api::Address(book()), &package, 1, &s1).0;
    *chain.opening.lock().unwrap() = Some((package, tee_market_api::k1::stream_init(&s1)));
    publish_deployment(
        &chain,
        &crate::compact_terms(stream, 1, &s1).unwrap(),
        &s1.seller.rates,
    );
    let open = within(async {
        loop {
            let open = buyer.deals.lock().unwrap().first().cloned();
            if let Some(open) = open.filter(|open| open.kept.lock().unwrap().stream == Some(stream))
            {
                break open;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    // A handover to the buyer's box key, sealed over `address`, with `tamper` applied to the
    // ciphertext before the miner signs it.
    let handover = |address: &[u8], tamper: fn(&mut Vec<u8>)| {
        let to = <X25519HkdfSha256 as Kem>::sk_to_pk(&kept.keys.box_secret);
        let info = crate::handover_info(&stream);
        let (enc, mut tx) =
            hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
                &hpke::OpModeS::Base,
                &to,
                &info,
                &mut rand_core::OsRng,
            )
            .unwrap();
        let enc = enc.to_bytes();
        let mut ciphertext = tx.seal(address, b"").unwrap();
        tamper(&mut ciphertext);
        let sig = SigningKey::from_bytes(&[2; 32]).sign(&Sha256::digest(
            [info.as_slice(), &enc, &ciphertext].concat(),
        ));
        json!({"enc":hex::encode(enc),"ciphertext":hex::encode(ciphertext),"miner_sig":hex::encode(sig.to_bytes())})
    };
    for (unusable, refusal) in [
        // An in-range ciphertext of the right length that does not open under the buyer's key.
        (handover(b"127.0.0.1:8701", |c| c[0] ^= 1), "ciphertext"),
        // Opens, but to an address that is not `<host>:<port>` with a port from 1024.
        (handover(b"127.0.0.1:1023", |_| ()), "endpoint"),
        (handover(b"seller.example/x:8701", |_| ()), "endpoint"),
    ] {
        assert_eq!(open.deal.endpoint(&unusable), Err(refusal));
        chain.push(stream, "tee.stream.handover", unusable);
        // Reads are serialized, so a third read starts only after a view holding this handover
        // was stored and its waiters woken; the yields let the order's wait judge it.
        let read = chain.event_reads.load(SeqCst);
        within(async {
            while chain.event_reads.load(SeqCst) < read + 3 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!purchase.is_finished(), "{refusal}: the deal became ready");
        assert!(open.at.lock().unwrap().is_empty(), "{refusal}");
    }
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 2),
    );
    let ready = within(purchase).await.unwrap().unwrap();
    assert!(Arc::ptr_eq(&ready, &open));
    assert_eq!(*ready.at.lock().unwrap(), "127.0.0.1:8701");
}

/// C11, X1: a pending balance read of one stream leaves the other readable.
#[tokio::test]
async fn open_deals_read_their_balances_together() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, offer) = chain();
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "first", None, &offer);
    let other = observed_deal(&client, disk.path(), "other", &offer, DM);
    let buyer = client.buyer();
    let first = buyer.deal("first", MODEL).unwrap();
    let view = buyer.read().await;
    chain.balances_of.lock().unwrap().clear();
    chain
        .hold_balance
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let round = buyer.follow_deals(&view, vec![], vec![first, other.clone()]);
    tokio::pin!(round);
    assert!(poll_once(round.as_mut()).await.is_pending());
    assert_eq!(
        *chain.balances_of.lock().unwrap(),
        [STREAM, other.deal.stream]
    );
    chain.release_balance.notify_one();
    round.await;
}

#[tokio::test]
async fn automatic_funding_rechecks_closing_after_reading_the_balance() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    deal(&running, &chain, disk.path(), "funding", None, &dear);
    let buyer = running.buyer();
    let open = buyer.deal("funding", MODEL).unwrap();
    let view = buyer.read().await;
    *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
    chain
        .hold_balance
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let funding = buyer.duties(&open, &view);
    tokio::pin!(funding);
    assert!(poll_once(funding.as_mut()).await.is_pending());
    within(chain.balance_started.notified()).await;
    let mut events = view.events.clone();
    events.push(Event {
        chain_order: String::new(),
        id: vec![0xff],
        source: STREAM,
        name: "tee.stream.closing".into(),
        data: json!({"requested_at":NOW + 10}),
        block_time: NOW,
    });
    *buyer.view.lock().unwrap() = Arc::new(View { events, now: NOW });
    chain.release_balance.notify_one();
    // Poll before the follower can process the freshly stored closing event.
    assert!(poll_once(funding.as_mut()).await.is_ready());
    assert!(!chain.sends().iter().any(|send| send.1 == "market.next"));
    assert_eq!(open.topped.lock().unwrap().as_ref(), None);
}

#[tokio::test]
async fn close_refusal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.heard.lock().unwrap() = Some(NOW - 1201);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "closing", &dear, DM);
    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    let failure = |to: [u8; 64], status| json!({"to":hex::encode(to),"nonce":1,"status":status});
    chain.push(WALLET, "tee.call.failed", failure([11; 64], 1));
    chain.push(WALLET, "tee.call.failed", failure(observed_stream(), 0));
    for _ in 0..5 {
        running.buyer().read().await;
    }
    assert_eq!(chain.sends().len(), 1);
    let status = tee_market_api::status::NOT_EXPIRED;
    chain.push(
        WALLET,
        "tee.call.failed",
        failure(observed_stream(), status),
    );
    within(async {
        loop {
            let record: Value = serde_json::from_slice(&close_record(disk.path())).unwrap();
            if record["sent"][0] == json!([1, status]) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(chain.sends().len(), 1);
    running.shutdown();

    publish_deployment(&chain, &open.terms, &open.rates);
    chain.push(
        observed_stream(),
        "tee.stream.closing",
        json!({"requested_at":NOW - 1}),
    );
    let _restarted = client(&chain, disk.path()).await;
    assert_eq!(chain.sends().len(), 2);
    assert_eq!(chain.sends()[0], chain.sends()[1]);
}

fn book_data(retained: Vec<tee_market_api::book::RetainedBookRecord>) -> Vec<u8> {
    use tee_market_api::{codec::Fixed, BookInit, BookState, Decode, Encode, Shared};
    let state = BookState {
        init: BookInit {
            model_name: tee_market_api::ModelName::new(MODEL.as_bytes()).unwrap(),
            model_hash: Sha256::digest(MODEL).into(),
            shared: Shared::from_bytes(&[0; Shared::LEN]).unwrap(),
            flags: 0,
        },
        offers: Vec::new(),
        order_counter: 1,
        fund_next: 0,
        market: None,
        boosts: Default::default(),
        deploying: 0,
        failed: Default::default(),
        retained,
    };
    [vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat()
}

fn failed_deployment(chain: &Recorder, offer: &Offer) -> Vec<u8> {
    use tee_market_api::book::RetainedBookRecord;
    let s1 = original_terms(&Keys::fresh(), offer);
    let stream = observed_stream();
    let account = stream[32..].try_into().unwrap();
    let init = tee_market_api::k1::stream_init(&s1);
    let mut retained = tee_market_api::book::stream_init_records(account, 1, &init);
    retained.push(RetainedBookRecord::FailedBacking {
        account,
        handover_backing: s1.handover_backing,
    });
    *chain.book_state.lock().unwrap() = Some(book_data(retained));
    let terms = crate::compact_terms(stream, 1, &s1).unwrap();
    publish_deployment(chain, &terms, &offer.rates);
    terms
}

#[tokio::test]
async fn unresolved_reclaim() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    failed_deployment(&chain, &dear);
    let stream = observed_stream();
    let running = client(&chain, disk.path()).await;
    assert_eq!(chain.sends()[0].1, "stream.close");
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(stream)}),
    );
    let sends = within(chain.sent(2)).await;
    assert_eq!(
        (sends[1].0, sends[1].1.as_str()),
        (book(), "market.reclaim")
    );
    running.shutdown();

    let restarted = client(&chain, disk.path()).await;
    assert_eq!(chain.sends().len(), 2);
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(book()),"nonce":2,"status":1}),
    );
    let sends = within(chain.sent(3)).await;
    assert_eq!(sends[1], sends[2]);
    restarted.shutdown();
}

#[tokio::test]
async fn permanent_reclaim_refusal_is_reported_without_resending() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let terms = failed_deployment(&chain, &dear);
    let stream = observed_stream();
    chain.push(
        book(),
        "tee.stream.failed",
        json!({"stream":hex::encode(stream)}),
    );
    let running = client(&chain, disk.path()).await;
    let sends = within(chain.sent(1)).await;
    assert_eq!(sends[0].1, "market.reclaim");
    let status = tee_market_api::status::MALFORMED;
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(book()),"nonce":1,"status":status}),
    );
    let buyer = running.buyer();
    buyer
        .reclaim(buyer.read().await.as_ref(), book(), &terms)
        .await;
    assert_eq!(chain.sends().len(), 1);
    let record: Value =
        serde_json::from_slice(&std::fs::read(crate::reclaim_file(disk.path(), stream)).unwrap())
            .unwrap();
    assert_eq!(record["refusal"].as_u64(), Some(u64::from(status)));
    running.shutdown();
    let restarted = client(&chain, disk.path()).await;
    let buyer = restarted.buyer();
    buyer
        .reclaim(buyer.read().await.as_ref(), book(), &terms)
        .await;
    assert_eq!(chain.sends().len(), 1);
}

/// C11: the first listing of a Book that the view already holds takes that view, with its block
/// time, and every later one a read of its own.
#[tokio::test]
async fn the_first_listing_takes_the_view_already_read() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let client = client(&chain, disk.path()).await;
    chain
        .unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first = client.offers(MODEL).await;
    assert!(first.available && first.at == NOW);
    assert_eq!(first.offers.len(), 2);
    assert!(!client.offers(MODEL).await.available);
}

#[tokio::test]
async fn unavailable_discovery() {
    let disk = tempfile::tempdir().unwrap();
    let chain = Arc::new(Recorder::default());
    let running = client(&chain, disk.path()).await;
    let empty = running.offers(MODEL).await;
    assert!(empty.available && empty.at == NOW && empty.offers.is_empty());
    assert_eq!(
        running
            .buy(MODEL, Selection::Auto, Funding::Auto)
            .await
            .err(),
        Some(Error::NoOffer)
    );
    // The test transport models an unavailable answer with no authenticated block time.
    chain
        .unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let unavailable = running.offers(MODEL).await;
    assert!(!unavailable.available && unavailable.offers.is_empty());
    let blank = tempfile::tempdir().unwrap();
    let fresh = client(&chain, blank.path()).await;
    assert!(!fresh.offers(MODEL).await.available);
    assert_eq!(
        running
            .buy(MODEL, Selection::Auto, Funding::Auto)
            .await
            .err(),
        Some(Error::Transport)
    );
}

#[tokio::test]
async fn expired_replacement() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let lasting = |at, expires_at| Offer {
        expires_at,
        ..offer(1, 1_000, at)
    };
    chain.events.lock().unwrap().retain(|e| e.source != book());
    store(&chain, &lasting(NOW - 303, NOW - 3));
    chain.events.lock().unwrap().last_mut().unwrap().block_time = NOW - 302;
    store(&chain, &lasting(NOW - 1, NOW + 299));
    let running = client(&chain, disk.path()).await;
    assert_eq!(info(&running, 1).await.expires_at, NOW + 299);
    store(&chain, &lasting(NOW, NOW + 300));
    assert_eq!(info(&running, 1).await.expires_at, NOW + 300);
}

/// C8: a second program on the state of a running one is refused before it reads a deal.
#[tokio::test]
async fn a_second_start_on_one_state_is_refused() {
    let state = tempfile::tempdir().unwrap();
    let config = Config {
        network_dir: state.path().join("no network"),
        wallet_key: "key".into(),
        wallet_address: hex::encode([1; 64]),
        state: state.path().into(),
    };
    let running = std::fs::File::create(state.path().join("running.lock")).unwrap();
    running.lock().unwrap();
    let refused = Client::open(&config, &[], true).await.err().unwrap();
    let text = "another running program uses the state";
    assert!(refused.starts_with(text), "{refused}");
    drop(running);
    // The state is free again: the start goes on to the missing network.
    let failed = Client::open(&config, &[], true).await.err().unwrap();
    assert!(!failed.starts_with(text), "{failed}");
}

mod covered;

#[path = "sdk_rule_tests.rs"]
mod rule_tests;

/// K3: the network retires the miner release `release` at `retire_at`.
fn retire(chain: &Recorder, release: &str, retire_at: u64) {
    let k3 = k1::code_store(&packages(), &[8; 32]);
    let retiring = json!({"release_id":release,"retire_at":retire_at});
    chain.push(k3, "tee.release.retiring", retiring);
}

/// U4, K3: from the `retire_at` of its miner release on a program sends no `order`, whichever way it
/// buys, and names the reason; before that time and for another release it buys. The newest
/// `retire_at` of a release counts. The transport serves only the accounts that the client follows.
#[tokio::test]
async fn u4_a_program_of_a_retired_release_orders_nothing() {
    let other = "0".repeat(64);
    for (retirements, outdated) in [
        (vec![], false),
        (vec![(sdk::RELEASE, NOW - 1)], true),
        (vec![(sdk::RELEASE, NOW)], true),
        (vec![(sdk::RELEASE, NOW + 1000)], false),
        (vec![(other.as_str(), NOW - 1)], false),
        (vec![(sdk::RELEASE, NOW + 1000), (sdk::RELEASE, NOW)], true),
        (
            vec![(sdk::RELEASE, NOW - 1), (other.as_str(), NOW + 1000)],
            true,
        ),
        (
            vec![(sdk::RELEASE, NOW + 1), (sdk::RELEASE, NOW + 1000)],
            false,
        ),
    ] {
        for way in ["direct", "automatic", "manual", "call"] {
            let case = format!("{way} {retirements:?}");
            let disk = tempfile::tempdir().unwrap();
            let (mut chain, _, dear) = chain();
            Arc::get_mut(&mut chain).unwrap().scoped = true;
            for (release, retire_at) in &retirements {
                retire(&chain, release, *retire_at);
            }
            let client = Arc::new(client(&chain, disk.path()).await);
            let selected = info(&client, 2).await;
            let buying = {
                let client = client.clone();
                let (direct, money) = (Selection::Direct(Box::new(selected)), minimum(&dear));
                tokio::spawn(async move {
                    let (selection, funding) = match way {
                        "direct" => (direct, Funding::Auto),
                        "automatic" => (Selection::Auto, Funding::Auto),
                        "manual" => (direct, Funding::Manual(money)),
                        _ => {
                            let call = client.chat(json!({"model":MODEL,"messages":[]}), None);
                            return call.await.err();
                        }
                    };
                    client.buy(MODEL, selection, funding).await.err()
                })
            };
            if outdated {
                let error = within(buying).await.unwrap();
                assert_eq!(error, Some(Error::Outdated), "{case}");
                assert!(chain.sends().is_empty(), "{case}");
                assert!(Kept::read(disk.path()).is_empty(), "{case}");
            } else {
                assert_eq!(within(chain.sent(1)).await[0].1, "market.order", "{case}");
                buying.abort();
            }
        }
    }
}

/// U4: every order of a call meets the retirement, also one that follows an order of before it. A buyer
/// client without a release, the one of a daughter, goes on for its lease (U3).
#[tokio::test]
async fn u4_each_order_of_a_call_meets_the_retirement() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    retire(&chain, sdk::RELEASE, NOW);
    let client = client(&chain, disk.path()).await;
    let (key, failed) = (("late".to_owned(), MODEL.to_owned()), Mutex::default());
    let ordered = client.buyer().order_funded(&key, &dear, None, &failed);
    assert!(within(ordered).await.is_none());
    assert_eq!(failed.into_inner().unwrap(), Some(Error::Outdated));
    assert!(chain.sends().is_empty());
    *client.buyer().release.lock().unwrap() = None;
    let buyer = client.buyer().clone();
    let ordering = tokio::spawn(async move { buyer.order(&key, &dear).await });
    assert_eq!(within(chain.sent(1)).await[0].1, "market.order");
    ordering.abort();
}

/// U4: a program whose market has nothing left for it learns that it must update, not that there is
/// no offer.
#[tokio::test]
async fn u4_an_empty_book_does_not_hide_the_retirement() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, ..) = chain();
    retire(&chain, sdk::RELEASE, NOW);
    let client = client(&chain, disk.path()).await;
    let bought = within(client.buy("other", Selection::Auto, Funding::Auto)).await;
    assert_eq!(bought, Err(Error::Outdated));
}

/// U4: the program's own clock runs on from the last block that it read, so an event reader that is
/// behind does not carry it past an announced `retire_at`.
#[tokio::test]
async fn u4_a_reader_that_is_behind_pays_nothing_after_the_announced_time() {
    for (elapsed, outdated) in [(999, false), (1000, true)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
        retire(&chain, sdk::RELEASE, NOW + 1000);
        let client = Arc::new(client(&chain, disk.path()).await);
        chain.unavailable.store(true, SeqCst);
        let buyer = client.buyer();
        *buyer.protected_clock.lock().unwrap() = (NOW + elapsed, std::time::Instant::now());
        assert_eq!(buyer.view.lock().unwrap().now, NOW);
        let calling = {
            let client = client.clone();
            let body = json!({"model":MODEL,"messages":[]});
            tokio::spawn(async move { client.chat(body, None).await.err() })
        };
        if outdated {
            assert_eq!(within(calling).await.unwrap(), Some(Error::Outdated));
        } else {
            assert_eq!(within(chain.sent(1)).await[0].1, "market.order");
            calling.abort();
        }
        let before = chain.sends().len();
        deal(&client, &chain, disk.path(), "aa01", AA, &dear);
        let view = View {
            events: chain.events.lock().unwrap().clone(),
            now: NOW,
        };
        let open = buyer.deal("aa01", MODEL).unwrap();
        buyer.duties(&open, &view).await;
        let sends = chain.sends()[before..].to_vec();
        let nexts = sends.iter().filter(|send| send.1 == "market.next").count();
        assert_eq!(nexts, usize::from(!outdated));
    }
}

/// U4, U3: a deal that is open at the retirement gets no `next`, neither the automatic one nor the
/// buyer's own, and the buyer still closes it (C6).
#[tokio::test]
async fn u4_an_open_deal_gets_no_more_money_and_still_closes() {
    for (session, purchase) in [("aa01", AA), ("dm01", DM)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
        retire(&chain, sdk::RELEASE, NOW);
        let client = client(&chain, disk.path()).await;
        deal(&client, &chain, disk.path(), session, purchase, &dear);
        let view = View {
            events: chain.events.lock().unwrap().clone(),
            now: NOW,
        };
        let open = client.buyer().deal(session, MODEL).unwrap();
        client.buyer().duties(&open, &view).await;
        let handle = client.session(session, MODEL).unwrap();
        if purchase == DM {
            assert_eq!(client.fund(&handle, 1234).await, Err(Error::Outdated));
        }
        assert!(chain.sends().is_empty(), "{session}");
        assert_eq!(client.close(&handle), Ok(()));
        let sends = within(chain.sent(1)).await;
        assert_eq!((sends[0].0, sends[0].1.as_str()), (STREAM, "stream.close"));
    }
}

/// U4, C2: the seller of an open deal does not answer. No other offer can be ordered, so the deal is
/// not closed for a successor.
#[tokio::test]
async fn u4_a_deal_without_a_possible_successor_stays_open() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, _) = chain();
    retire(&chain, sdk::RELEASE, NOW);
    let client = client(&chain, disk.path()).await;
    deal(&client, &chain, disk.path(), "lazy", None, &cheap);
    let body = json!({"model":MODEL,"messages":[],"session_id":"lazy"});
    let answer = within(client.chat(body, None)).await.err();
    assert!(
        matches!(answer, Some(Error::NoAnswer(Some(_)))),
        "{answer:?}"
    );
    assert!(client.buyer().deal("lazy", MODEL).is_some());
    assert!(chain.sends().is_empty());
}

/// U4, B14, C6: a retired program still closes a deal that it does not know and claims the money of a
/// failed deploy.
#[tokio::test]
async fn u4_the_money_of_a_failed_deploy_still_comes_back() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    failed_deployment(&chain, &dear);
    retire(&chain, sdk::RELEASE, NOW);
    let client = client(&chain, disk.path()).await;
    assert_eq!(within(chain.sent(1)).await[0].1, "stream.close");
    let failed = json!({"stream":hex::encode(observed_stream())});
    chain.push(book(), "tee.stream.failed", failed);
    let sends = within(chain.sent(2)).await;
    assert_eq!(
        (sends[1].0, sends[1].1.as_str()),
        (book(), "market.reclaim")
    );
    client.shutdown();
}

/// U4: a ready program tells its user once to update, also while its open deals serve every call.
#[tokio::test]
async fn u4_the_news_tell_the_user_to_update() {
    for (retire_at, told) in [(NOW, 1), (NOW + 100_000, 0)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, ..) = chain();
        retire(&chain, sdk::RELEASE, retire_at);
        let client = client(&chain, disk.path()).await;
        let said = Mutex::new(Vec::new());
        let news = client.news(
            || None,
            std::time::Duration::from_millis(1),
            |words| said.lock().unwrap().push(words),
        );
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), news).await;
        assert_eq!(*said.lock().unwrap(), vec![sdk::UPDATE.to_owned(); told]);
    }
}

#[test]
fn one_large_request_does_not_raise_the_deposit() {
    let rates = one_row([1_000_000; 3], 2_000_000);
    let mut money = crate::Money::new(rates.clone(), 50, &Fees::market());
    let target = 1_000_000 + 5_000 + tee_market_api::PAYOUT_FEE + report(&rates);
    money.ready = true;
    money.balance = economics::invoice_keep() + target;
    assert!(money.cost(None) > target);
    assert_eq!(money.top_up(), None);
    money.balance -= 1;
    assert_eq!(money.top_up(), Some(1));
}

#[tokio::test]
async fn own_unit_order_funds_the_requested_count() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, mut selected) = chain();
    selected.rates.lines.truncate(1);
    selected.rates.lines[0].kind = 16;
    selected.rates.lines[0].price = 7_000_000;
    assert_eq!(selected.rates.reserve(None), Some(0));
    selected.ordered = 3 * 7;
    let mut money = crate::Money::new(selected.rates.clone(), 50, &Fees::market());
    money.ordered = selected.ordered;
    money.ready = true;
    money.balance = economics::invoice_keep() + 1;
    let cost = money.cost(None);
    assert_eq!(money.top_up(), Some(cost - 1));
    let client = client(&chain, disk.path()).await;
    let view = client.buyer().view.lock().unwrap();
    assert_eq!(
        client.buyer().deal_money(&selected, &view),
        economics::deal_network_fee_for_rates(&selected.rates)
            + funding(21)
            + report(&selected.rates)
    );
}

#[tokio::test]
async fn the_order_separates_principal_and_commission_from_native_funding() {
    for (length, price, business) in [
        (128_000, 8_000, 8_040),
        (256_000, 8_000, 8_040),
        (128_000, 2, 3),
        (256_000, 8_000_000, 8_040_000),
    ] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, mut selected) = chain();
        selected.rates = one_row([price / 2, 0, price], length);
        selected.signed_at = NOW - 1;
        store(&chain, &selected);
        let client = client(&chain, disk.path()).await;
        let offer = Selection::Direct(Box::new(info(&client, 2).await));
        let task = tokio::spawn(async move { client.buy(MODEL, offer, Funding::Auto).await });
        let sends = chain.sent(1).await;
        task.abort();
        let _ = task.await;
        let (to, method, fields, value) = &sends[0];
        assert_eq!((*to, method.as_str()), (book(), "market.order"));
        let fixed = economics::deal_network_fee_for_rates(&selected.rates)
            + order_funding()
            + report(&selected.rates);
        assert_eq!(ordered(fields), ([2; 64], selected.rates));
        let per_request = economics::request_payout_funding(1);
        assert_eq!(*value - fixed - per_request, business);
    }
}

/// C1-C4: a call that found no offer has no seller to wait for.
#[tokio::test]
async fn no_offer_for_the_requested_model() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, disk.path()).await;
    let body = json!({"model":"unsold-model","messages":[]});
    assert_eq!(
        running.call(body.clone(), None).await.err(),
        Some(Error::NoOffer)
    );
    assert_eq!(running.chat(body, None).await.err(), Some(Error::NoOffer));
    assert!(orders(&chain).is_empty());
}

#[tokio::test]
async fn deployed_wallet_stays_short_until_the_later_return_is_visible() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let money = minimum(&dear);
    let needed = money + order_funding();
    // A refusal is visible before the separate return changes the finalized balance.
    chain.refuses.store(true, SeqCst);
    let mut shortfalls = Vec::new();
    for balance in [0, needed - 1, needed - 1] {
        *chain.wallet.lock().unwrap() = Some(balance);
        let direct = Selection::Direct(Box::new(selected.clone()));
        let result = client.buy(MODEL, direct, Funding::Manual(money)).await;
        shortfalls.push(result.err());
    }
    assert_eq!(
        shortfalls,
        [0, needed - 1, needed - 1].map(|balance| Some(Error::NoFunds { needed, balance })),
        "only observed funds can pay for a new purchase"
    );
    assert!(chain.sends().is_empty(), "short wallets cannot send");
    *chain.wallet.lock().unwrap() = Some(needed);
    let direct = Selection::Direct(Box::new(selected));
    assert_eq!(
        client.buy(MODEL, direct, Funding::Manual(money)).await,
        Err(Error::Failed),
        "exact funding reaches the send refusal"
    );
}

/// 9cd1b304 dde6e77f 149d15a3 bfba5d5c 600d0ba6 d3fbc762
#[test]
fn report_rows_preserve_order_usage_money_and_identity() {
    use tee_market_api::{Address, ClosedArgs, InvoiceList, InvoiceRow};
    let row = InvoiceRow {
        n: 9,
        first_token_ms: 99,
        generation_ms: 500,
        status: 1,
        code: 200,
        usage: vec![
            tee_market_api::LineCount { line: 0, count: 5 },
            tee_market_api::LineCount { line: 1, count: 2 },
            tee_market_api::LineCount { line: 2, count: 1 },
            tee_market_api::LineCount { line: 3, count: 2 },
            tee_market_api::LineCount { line: 4, count: 3 },
        ],
    };
    let args = ClosedArgs {
        report_hash: [1; 32],
        amount: 14,
        commission_bp: 50,
        list: InvoiceList {
            rows: vec![
                row.clone(),
                InvoiceRow {
                    n: 2,
                    status: 6,
                    ..row
                },
            ],
        },
        seller_wallet: Address([2; 64]),
        rates: one_row([1_000_000; 3], 128),
        provider_id: [3; 32],
    };
    let mut event = Event {
        chain_order: String::new(),
        id: vec![0; 36],
        source: book(),
        block_time: 123,
        name: "tee.request.closed".into(),
        data: json!({"stream":hex::encode([4;64]),
        "seller_wallet":hex::encode([2;64]),"report_hash":hex::encode([1;32]),
        "amount":"14","commission":"1","count":2,"rows":report_rows(&args.list)}),
    };
    let rows = crate::network::results(&event, &args.rates, 50).unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].id, rows[1].id);
    assert_eq!(rows[0].block_time, 123);
    assert_eq!(rows[0].data["n"], 9);
    assert_eq!(rows[1].data["n"], 2);
    assert_eq!(rows[0].data["amount"], "13");
    assert_eq!(rows[1].data["amount"], "1");
    assert_eq!(rows[1].data["commission"], "0");
    assert_eq!(rows[1].data["write_long"], 2);
    assert_eq!(rows[1].data["status"], 6);
    let mut money = crate::Money::new(args.rates.clone(), 50, &Fees::market());
    money.open.extend([(2, 1), (3, 2), (9, 3)]);
    for result in rows {
        money.event(&result.name, &result.data);
    }
    assert_eq!(money.open.into_iter().collect::<Vec<_>>(), [(3, 2)]);
    for key in ["count", "amount", "commission", "rows"] {
        let saved = event.data[key].take();
        assert!(crate::network::results(&event, &args.rates, 50).is_none());
        event.data[key] = saved;
    }
}

/// C9, C10, G8. The same disk, Stream, number and minute span the
/// missing answer and the finalized report, then a second history read.
#[tokio::test]
async fn paid_restart() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let stream = observed_stream();
    let live = observed_deal(&running, disk.path(), "dm", &dear, DM);
    publish_deployment(&chain, &live.terms, &live.rates);
    chain.push(stream, "tee.stream.funded", json!({}));
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover_to(&breaking_seller(), stream, &live.deal.keys, 2),
    );
    let session = running.session("dm", MODEL).unwrap();
    let free = 1u128 << 64;
    let open = |free| SessionState::Open {
        stream,
        rates: dear.rates.clone(),
        free: Some(free),
    };
    *chain.balance.lock().unwrap() = Some(economics::invoice_keep() + free);
    until(&running, "dm", open(free)).await;
    let body = json!({"model":MODEL,"messages":[]});
    let call = running.chat_with_id("own", body, Some(&session)).await;
    let request = Request { stream, n: 1 };
    assert_eq!(call.err(), Some(Error::NoAnswer(Some(request))));
    let stream = hex::encode(stream);
    let closed = json!({"stream":stream,"n":1,"status":1,"code":200,"input":10,"cached":0,"output":5,"write_short":0,"write_long":0,
        "amount":"20","commission":"1"});

    let before = running.records().unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].paid, None);
    let reserved = running
        .buyer()
        .deal("dm", MODEL)
        .unwrap()
        .open
        .lock()
        .unwrap()[&1];
    assert!(reserved > 21);
    assert_eq!(
        running.session_state("dm", MODEL).unwrap(),
        open(free - reserved)
    );
    drop(live);
    running.shutdown();

    let second = client(&chain, disk.path()).await;
    until(&second, "dm", open(free - reserved)).await;
    assert_eq!(second.records().unwrap()[0].paid, None);
    let after = free - 20 - 1;
    *chain.balance.lock().unwrap() = Some(economics::invoice_keep() + after);
    chain.push(book(), "tee.request.closed", closed);
    within(async {
        while second.records().unwrap()[0].paid.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    second.shutdown();

    let third = client(&chain, disk.path()).await;
    for _ in 0..3 {
        third.buyer().read().await;
        let ledger = third.records().unwrap();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].request, request);
        assert_eq!(ledger[0].paid, Some(21), "paid.charge");
        assert_eq!(ledger[0].certified, Some([10, 0, 5, 0, 0]));
        assert_eq!(ledger[0].id, "own");
    }
    let deal = third.buyer().deal("dm", MODEL).unwrap();
    assert!(deal.open.lock().unwrap().is_empty(), "paid.reserve");
    until(&third, "dm", open(after)).await;
    let (n, _, _) = third.buyer().request(&deal, &json!({"model":MODEL})).await;
    assert_eq!(n, 2, "paid.next");
    assert_eq!(
        third.session_state("dm", MODEL).unwrap(),
        open(after - reserved)
    );
    third.shutdown();
}

#[tokio::test]
async fn close_retry_needs_new_funding_after_refusal() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.heard.lock().unwrap() = Some(NOW);
    let running = client(&chain, disk.path()).await;
    let _open = observed_deal(&running, disk.path(), "closing", &dear, DM);
    chain.push(observed_stream(), "tee.stream.handover", json!({}));
    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    let stream = observed_stream();
    *chain.balance.lock().unwrap() = Some(1);
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(stream),"nonce":1,"status":56}),
    );
    for _ in 0..5 {
        running.buyer().read().await;
    }
    assert_eq!(chain.sends().len(), 2);
    assert_eq!(chain.sends()[1].1, "receive");
    chain.push(stream, "tee.stream.topped_up", json!({}));

    for _ in 0..5 {
        running.buyer().read().await;
    }
    assert_eq!(chain.sends().len(), 3);
    assert_eq!(chain.sends()[2].1, "stream.close");
}

#[tokio::test]
async fn a_short_stream_is_restored_once_across_restart_and_rent() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.heard.lock().unwrap() = Some(NOW);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "minimum", &dear, DM);
    let stream = open.deal.stream;
    *chain.balance.lock().unwrap() = Some(7_875_845);
    let view = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW,
    };
    running.buyer().duties(&open, &view).await;
    assert!(chain.sends().is_empty());
    chain.push(stream, "tee.stream.handover", json!({}));
    let view = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW,
    };
    for _ in 0..3 {
        running.buyer().duties(&open, &view).await;
    }
    assert_eq!(
        chain.sends(),
        [(stream, "receive".to_string(), b"{}".to_vec(), 1_992_124_155)]
    );
    drop(open);
    running.shutdown();
    let restarted = client(&chain, disk.path()).await;
    let buyer = restarted.buyer();
    buyer.restore_minimum(stream, 7_875_845, 0, &view).await;
    assert_eq!(chain.sends().len(), 1);

    chain.push(stream, "tee.stream.topped_up", json!({}));
    let view = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW + 1,
    };
    buyer.restore_minimum(stream, 1_000_000_000, 0, &view).await;
    assert_eq!(chain.sends().len(), 1);
    for _ in 0..3 {
        buyer.restore_minimum(stream, 999_999_264, 0, &view).await;
    }
    assert_eq!(chain.sends().len(), 2);
    assert_eq!(chain.sends()[1].3, 1_000_000_736);
    chain.push(stream, "tee.stream.topped_up", json!({}));
    let view = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW + 3600,
    };
    buyer
        .restore_minimum(stream, 2_000_000_000 - 736 * 3600, 0, &view)
        .await;
    assert_eq!(chain.sends().len(), 2);
    restarted.shutdown();
}

/// G11, G8: money sent to an address without an account stays there, and the wallet reports it with
/// status 10. It was paid, so it does not go out again, also after a restart. A Stream that is
/// frozen returned the money, so that payment is made again.
#[tokio::test]
async fn a_restoration_at_an_address_without_an_account_is_not_paid_twice() {
    for (status, sends) in [(10, 1), (12, 2)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, _) = chain();
        let running = client(&chain, disk.path()).await;
        let stream = observed_stream();
        let view = || View {
            events: chain.events.lock().unwrap().clone(),
            now: NOW,
        };
        let buyer = running.buyer();
        buyer.restore_minimum(stream, 7, 0, &view()).await;
        assert_eq!(chain.sends().len(), 1);
        let refused = json!({"to":hex::encode(stream),"nonce":1,"status":status});
        chain.push(WALLET, "tee.call.failed", refused);
        for _ in 0..3 {
            buyer.restore_minimum(stream, 7, 0, &view()).await;
        }
        assert_eq!(chain.sends().len(), sends, "{status}");
        running.shutdown();
        let restarted = client(&chain, disk.path()).await;
        let buyer = restarted.buyer();
        buyer.restore_minimum(stream, 7, 0, &view()).await;
        assert_eq!(chain.sends().len(), sends, "{status}: restart");
        restarted.shutdown();
    }
}

/// G11, P19: the Book refuses the `next` of an automatic deal. Too little money is never sent again
/// as it was, a `next` without a receiver was paid, and after another refusal the `next` goes again.
#[tokio::test]
async fn g11_a_next_that_was_too_small_or_paid_is_not_repeated() {
    let short = tee_market_api::status::NOT_COVERED;
    for (status, again) in [(short, false), (10, false), (12, true)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(tee_market_api::ACCOUNT_MINIMUM);
        let client = client(&chain, disk.path()).await;
        deal(&client, &chain, disk.path(), "aa01", AA, &dear);
        let nexts = || {
            let mut sends = chain.sends();
            sends.retain(|sent| sent.1 == "market.next");
            sends
        };
        let first = within(chain.sent(1)).await.remove(0);
        assert_eq!(first.1, "market.next");
        let to = hex::encode(book());
        let sent = json!({"to":to,"nonce":1,"value":first.3.to_string(),
            "method":method::MARKET_NEXT});
        chain.push(WALLET, "tee.wallet.sent", sent);
        let refused = json!({"to":to,"nonce":1,"status":status});
        chain.push(WALLET, "tee.call.failed", refused);
        let buyer = client.buyer();
        let open = buyer.deal("aa01", MODEL).unwrap();
        for _ in 0..5 {
            buyer.duties(&open, buyer.read().await.as_ref()).await;
        }
        assert_eq!(nexts().len() > 1, again, "{status}");
    }
}

/// B5, P19: a `reclaim` that the Book refused as too small is not sent again with the same money.
#[tokio::test]
async fn b5_a_reclaim_that_was_too_small_is_not_repeated() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let terms = failed_deployment(&chain, &dear);
    let failed = json!({"stream":hex::encode(observed_stream())});
    chain.push(book(), "tee.stream.failed", failed);
    let running = client(&chain, disk.path()).await;
    let first = within(chain.sent(1)).await.remove(0);
    assert_eq!(first.1, "market.reclaim");
    assert_eq!(first.3, book_call_funding(method::MARKET_RECLAIM));
    let to = hex::encode(book());
    let sent = json!({"to":to,"nonce":1,"value":first.3.to_string(),
        "method":method::MARKET_RECLAIM});
    chain.push(WALLET, "tee.wallet.sent", sent);
    let refused = json!({"to":to,"nonce":1,"status":tee_market_api::status::NOT_COVERED});
    chain.push(WALLET, "tee.call.failed", refused);
    let buyer = running.buyer();
    for _ in 0..5 {
        let view = buyer.read().await;
        buyer.reclaim(view.as_ref(), book(), &terms).await;
    }
    assert_eq!(chain.sends().len(), 1);
}

/// G8. The payment goes to the live Stream and includes outstanding native debt.
#[tokio::test]
async fn g8_observed_debt_crosses_the_floor_by_one() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, dir.path()).await;
    let buyer = running.buyer();
    let floor = tee_market_api::ACCOUNT_MINIMUM;
    let stream = observed_stream();
    let view = View {
        events: Vec::new(),
        now: NOW,
    };
    buyer.restore_minimum(stream, floor + 7, 7, &view).await;
    assert!(chain.sends().is_empty(), "at the minimum after debt");
    buyer.restore_minimum(stream, floor + 6, 7, &view).await;
    assert_eq!(
        chain.sends(),
        [(stream, "receive".to_string(), b"{}".to_vec(), floor + 1)]
    );
    running.shutdown();
}

/// A final close can consume the whole balance before the buyer reads its event.
/// A payment sent into the inactive Stream cannot become a close return.
#[tokio::test]
async fn g8_no_payment_into_a_closing_stream_after_a_suspended_read() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "race", &dear, DM);
    let stream = open.deal.stream;
    chain.push(stream, "tee.stream.handover", json!({}));
    let buyer = running.buyer().clone();
    let view = View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW,
    };
    *chain.balance.lock().unwrap() = Some(0);
    chain
        .hold_balance
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let pending = buyer.duties(&open, &view);
    tokio::pin!(pending);
    assert!(poll_once(pending.as_mut()).await.is_pending());
    within(chain.balance_started.notified()).await;
    let mut events = view.events.clone();
    events.push(Event {
        chain_order: String::new(),
        id: vec![0xff],
        source: stream,
        name: "tee.stream.closing".into(),
        data: json!({"requested_at":NOW + 10}),
        block_time: NOW,
    });
    *buyer.view.lock().unwrap() = Arc::new(View { events, now: NOW });
    chain.release_balance.notify_one();
    assert!(poll_once(pending.as_mut()).await.is_ready());
    assert!(chain.sends().is_empty(), "the close overtook the read");
    running.shutdown();
}

/// S5, G8: the last bill gives the whole balance of a deal away. A client whose view does not show
/// the end yet reads an empty account, and pays nothing into it, because an ended deal keeps it.
#[tokio::test]
async fn g8_no_payment_into_an_ended_stream_whose_end_is_not_seen_yet() {
    for (closing, done) in [(false, true), (true, true), (false, false), (true, false)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        let running = client(&chain, disk.path()).await;
        let open = observed_deal(&running, disk.path(), "ended", &dear, DM);
        let stream = open.deal.stream;
        chain.push(stream, "tee.stream.handover", json!({}));
        if closing {
            let asked = json!({"requested_at":NOW});
            chain.push(stream, "tee.stream.closing", asked);
        }
        *chain.heard.lock().unwrap() = Some(NOW);
        chain.done.store(done, std::sync::atomic::Ordering::SeqCst);
        *chain.balance.lock().unwrap() = Some(0);
        for _ in 0..3 {
            running.buyer().read().await;
        }
        let paid: Vec<_> = chain.sends().iter().map(|sent| sent.1.clone()).collect();
        let expected: &[&str] = if done { &[] } else { &["receive"] };
        assert_eq!(paid, expected, "closing {closing} done {done}");
        running.shutdown();
    }
}

/// G8: the Boosts account of the buyer wallet is brought back to its start balance once for each
/// shortage, also across a restart. A read without an answer does not wait for the next time.
#[tokio::test]
async fn g8_the_buyers_boosts_account_keeps_its_minimum() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let running = client(&chain, disk.path()).await;
    let shared = tee_market_api::k1::shared_from_init(&[8; 32], packages().as_ref()).unwrap();
    let wallet = tee_market_api::Address(running.buyer().address);
    let boosts = tee_market_api::k1::boosts(&shared, &wallet).0;
    let view = |now| View {
        events: Vec::new(),
        now,
    };
    let answers = |funds| *chain.boosts.lock().unwrap() = Some(funds);
    let sends = || {
        let sends = chain.sends().into_iter();
        assert!(sends
            .clone()
            .all(|(to, method, ..)| to == boosts && method == "receive"));
        sends.map(|(.., value)| value).collect::<Vec<_>>()
    };
    let at = NOW + 600;
    running.buyer().restore_boosts(&view(at)).await;
    let at = at + 300;
    answers(Err("no answer".into()));
    running.buyer().restore_boosts(&view(at)).await;
    assert!(sends().is_empty());
    answers(Ok((1_000_000_004, 5)));
    running.buyer().restore_boosts(&view(at)).await;
    assert_eq!(sends(), [1_000_000_001]);
    // Not read again before its time, and not paid twice while the outcome is not known.
    for at in [at + 1, at + 600] {
        running.buyer().restore_boosts(&view(at)).await;
        assert_eq!(sends().len(), 1);
    }
    running.shutdown();
    let running = client(&chain, disk.path()).await;
    running.buyer().restore_boosts(&view(at + 1200)).await;
    assert_eq!(sends().len(), 1);
    // The transfer never ran.
    chain.unconsumed.lock().unwrap().insert(1);
    running.buyer().restore_boosts(&view(at + 1800)).await;
    assert_eq!(sends().len(), 2);
    // It arrived, and the account falls short again later.
    answers(Ok((2_000_000_000, 0)));
    running.buyer().restore_boosts(&view(at + 2400)).await;
    answers(Ok((0, 0)));
    running.buyer().restore_boosts(&view(at + 3000)).await;
    assert_eq!(sends(), [1_000_000_001, 1_000_000_001, 2_000_000_000]);
    running.shutdown();
}

/// C10, G8: a manual deal spends its buyer's funding only. Its own restoration adds nothing to
/// it, and the SHELL that anyone may add to the Stream takes nothing from it.
#[tokio::test]
async fn manual_restoration_is_not_spending_money() {
    const SHELL: u128 = tee_market_api::ACCOUNT_MINIMUM;
    let keep = economics::invoice_keep();
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    *chain.heard.lock().unwrap() = Some(NOW);
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "manual", &dear, DM);
    let stream = open.deal.stream;
    let funded = |amount: u128| {
        let amount = json!({"amount":amount.to_string()});
        chain.push(stream, "tee.stream.funded", amount);
    };
    let topped_up = || chain.push(stream, "tee.stream.topped_up", json!({}));
    let free = async |balance: u128| {
        *chain.balance.lock().unwrap() = Some(balance);
        running.buyer().read().await;
        *open.balance.lock().unwrap() = Some(balance);
        match running.session_state("manual", MODEL).unwrap() {
            SessionState::Open { free, .. } => free.unwrap(),
            _ => panic!("the deal is open"),
        }
    };
    funded(keep + 3 * SHELL);
    chain.push(stream, "tee.stream.handover", json!({}));
    topped_up();
    let stranger = free(keep + 3 * SHELL).await;
    assert_eq!(stranger, 3_000_000_000, "a stranger's SHELL");
    assert!(chain.sends().is_empty());

    free(SHELL - 1).await;
    assert_eq!(within(chain.sent(1)).await[0].1, "receive");
    topped_up();
    assert_eq!(free(2 * SHELL).await, 0, "the restoration");
    topped_up();
    assert_eq!(free(2 * SHELL).await, 0);

    funded(5 * SHELL);
    assert_eq!(free(keep + 6 * SHELL).await, 5_000_000_000);
    topped_up();
    let stranger = free(keep + 6 * SHELL).await;
    assert_eq!(stranger, 5_000_000_000, "a stranger's SHELL");
    let paid = json!({"stream":hex::encode(stream),"n":"1","amount":"1900000000","commission":"100000000"});
    chain.push(book(), "tee.request.closed", paid);
    assert_eq!(
        free(keep + 4 * SHELL).await,
        3_000_000_000,
        "the spent money"
    );
    assert_eq!(chain.sends().len(), 1);
}

#[tokio::test]
async fn close_before_handover_never_restores() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    let _open = observed_deal(&running, disk.path(), "closing", &dear, DM);

    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    let stream = observed_stream();
    *chain.balance.lock().unwrap() = Some(1);
    chain.push(
        WALLET,
        "tee.call.failed",
        json!({"to":hex::encode(stream),"nonce":1,"status":56}),
    );
    for _ in 0..5 {
        running.buyer().read().await;
    }
    assert_eq!(chain.sends().len(), 1);
}

/// 3.1: the wallet reads per block while a call waits for the view, and until the effect of a
/// message that the client sent in the background is read; otherwise it idles.
#[tokio::test]
async fn own_messages_set_the_pace_of_the_reads() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let client = client(&chain, disk.path()).await;
    let waits = async |waiting: bool| {
        within(async {
            while chain.waiting.load(SeqCst) != waiting {
                tokio::task::yield_now().await;
            }
        })
        .await
    };
    let buyer = client.buyer();
    waits(false).await;
    let hurried = std::sync::atomic::AtomicBool::new(false);
    let seen = buyer.wait(|_| {
        // The second look follows a read that this call waited for.
        let second = hurried.swap(true, SeqCst);
        second.then_some(())
    });
    let mut seen = Box::pin(seen);
    tokio::select! {
        biased;
        () = &mut seen => panic!("the first look is no wait"),
        () = std::future::ready(()) => {}
    }
    assert!(chain.waiting.load(SeqCst));
    within(seen).await;
    waits(false).await;

    let open = observed_deal(&client, disk.path(), "pace", &dear, DM);
    publish_deployment(&chain, &open.terms, &open.rates);
    let handle = client.session("pace", MODEL).unwrap();
    client.close(&handle).unwrap();
    within(chain.sent(1)).await;
    waits(true).await;
    // The wait for the seller's last bill is no wait for an own message.
    let stream = observed_stream();
    chain.push(stream, "tee.stream.closing", json!({"requested_at":NOW}));
    waits(false).await;
    chain.push(
        open.book,
        "tee.stream.ended",
        json!({"stream":hex::encode(stream)}),
    );
    waits(false).await;
}

#[tokio::test]
async fn an_order_out_of_fuel_is_not_sent_again() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let client = Arc::new(client(&chain, disk.path()).await);
    let selected = info(&client, 2).await;
    let buying = tokio::spawn(async move {
        client
            .buy(MODEL, Selection::Direct(Box::new(selected)), Funding::Auto)
            .await
    });
    let first = chain.sent(1).await[0].clone();
    let data = json!({"nonce":1,"to":hex::encode(book()),"status":31});
    chain.push(WALLET, "tee.call.failed", data);
    assert_eq!(buying.await.unwrap(), Err(Error::Refused(31)));
    assert_eq!(chain.sends().len(), 1);
    let fuel = tee_market_api::message_fuel(tee_market_api::method::MARKET_ORDER, &first.2);
    assert_eq!(*chain.order_fuels.lock().unwrap(), [fuel]);
}
