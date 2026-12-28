//! The SDK facade: offer inspection, direct selection without substitution, manual funding
//! without implicit top-up, and their refusals.

use crate::{
    digest,
    sdk::{
        Client, Config, Error, Funding, OfferInfo, RecordedUsage, Request, Selection, SessionState,
        Setup,
    },
    Event, Kept, Keys, Offer, Sent, View, Wallet,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{atomic::Ordering::SeqCst, Arc, Mutex},
};
use tee_market_api::{economics, BOOK_FEE};
use tee_seller::{k1, Fees};
use tokio::sync::Notify;

const MODEL: &str = "canonical";
const PARAMS: [u8; 64] = [0x31; 64];
const WALLET: [u8; 64] = [0x42; 64];
const TLS: [u8; 32] = [0x77; 32];
const NOW: u64 = 1_800_000_000;
const STREAM: [u8; 64] = [0x24; 64];
const BENCH: &str = "https://bench.example/v1";
const INVOICE_REPORT: u128 = 2;

#[test]
fn g8_invoice_report_positive_payment_reduces_free_money() {
    let mut money = crate::Money::new([1_000_000; 3], 1, 50, [1200, 3600], &Fees::MARKET);
    let keep = economics::invoice_keep();
    let pre_report_cost = 1 + 1 + tee_market_api::PAYOUT_FEE;
    money.balance = 60_008;
    assert_eq!(money.balance, keep + pre_report_cost);
    assert!(money.free() < money.cost(None) as i128);

    let cost = money.cost(None);
    assert_eq!(cost, pre_report_cost + tee_market_api::ROUTE);
    money.open.insert(1, cost);
    assert_eq!(money.free(), -(tee_market_api::ROUTE as i128));
    money.balance += tee_market_api::ROUTE;
    assert_eq!(money.free(), 0);
}

#[test]
fn g8_invoice_report_zero_payment_still_needs_funding() {
    let mut money = crate::Money::new([0; 3], 1, 50, [1200, 3600], &Fees::MARKET);
    let keep = economics::invoice_keep();
    money.balance = 50_005;
    assert_eq!(money.balance, keep);
    assert!(money.free() < money.cost(None) as i128);

    let cost = money.cost(None);
    assert_eq!(cost, tee_market_api::ROUTE);
    money.balance = keep + tee_market_api::ROUTE;
    assert_eq!(money.free(), cost as i128);
    money.open.insert(1, cost);
    assert_eq!(money.free(), 0);
    money.event("tee.stream.funded", &json!({"amount":"0"}));
    assert_eq!(money.top_up(1), Some(2 * tee_market_api::ROUTE));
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
        let mut money = crate::Money::new(
            prices,
            u32::try_from(length).unwrap(),
            commission_bp,
            [1200, 3600],
            &fees,
        );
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
    k1::PackageIds::Legacy([7; 320])
}

fn book() -> [u8; 64] {
    k1::book(&packages(), &[8; 32], MODEL)
}

type Sends = Vec<([u8; 64], String, Vec<u8>, u128)>;

/// A native transport that records every send and serves the events pushed to it.
#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Event>>,
    sends: Mutex<Sends>,
    sent: Notify,
    balance: Mutex<Option<u128>>,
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
    account_reads: std::sync::atomic::AtomicUsize,
    hold_account: std::sync::atomic::AtomicBool,
    account_started: Notify,
    release_account: Notify,
    event_reads: std::sync::atomic::AtomicUsize,
    /// Each send fails before it gets a nonce.
    refuses: std::sync::atomic::AtomicBool,
    /// The balance of the buyer wallet, if a read of it shows one.
    wallet: Mutex<Option<u128>>,
}

impl Recorder {
    fn push(&self, source: [u8; 64], name: &str, data: Value) {
        let mut events = self.events.lock().unwrap();
        let id = events.len().to_le_bytes().to_vec();
        events.push(Event {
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
            sends.push((to, method.into(), fields, value));
            nonce
        };
        self.sent.notify_waiters();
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
        let balance = (*self.wallet.lock().unwrap())?;
        (balance < value).then_some((value, balance))
    }
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.submit(to, method, fields, value, &mut |_| true).await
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
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        if self
            .hold_balance
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.balance_started.notify_one();
            self.release_balance.notified().await;
        }
        *self.balance.lock().unwrap()
    }
    /// Each read is a new block, with the events pushed so far.
    async fn events(&self) -> (Vec<Event>, u64) {
        self.event_reads
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::task::yield_now().await;
        if self.unavailable.load(std::sync::atomic::Ordering::SeqCst)
            || self
                .initial_empty
                .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return (Vec::new(), 0);
        }
        let follows = self.followed.lock().unwrap();
        let events = self.events.lock().unwrap();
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
                    || event.name == "tee.registration" && sells(&event.source)
            })
            .cloned()
            .collect();
        (events, NOW)
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        let view = self.events().await;
        (view.1 != 0).then_some(view)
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
        (account == book())
            .then(|| self.book_state.lock().unwrap().clone())
            .flatten()
    }
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.opening.lock().unwrap().clone()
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
}

/// The parameters and the offers of sellers 1 (cheap) and 2 (expensive).
fn chain() -> (Arc<Recorder>, Offer, Offer) {
    let chain = Arc::new(Recorder::default());
    let tuning = json!({"deal_ahead":1,"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    chain.push(
        PARAMS,
        "tee.params.market",
        json!({"market":{"closing_s":1200,"stream_idle_s":3600,"commission_bp":50}}),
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
    offer_in(&book(), seller, output_price, signed_at)
}

/// The offer of `seller` signed for the Book `book` (G10).
fn offer_in(book: &[u8; 64], seller: u8, output_price: u64, signed_at: u64) -> Offer {
    let key = SigningKey::from_bytes(&[seller; 32]);
    let mut offer = Offer {
        seller_wallet: [seller; 64],
        wallet_pubkey: [seller; 32],
        miner_pubkey: key.verifying_key().to_bytes(),
        tls_spki_sha256: TLS,
        prices: [1_000_000, 250_000, output_price],
        provider: BENCH.into(),
        context_length: 4096,
        signed_at,
        offer_sig: [0; 64],
        expires_at: NOW + 290,
        add_slots: 3,
        slot_backing: economics::deal_network_fee(1200, 3600),
        boost: [NOW - 400, NOW - 20],
        protected: None,
    };
    sign_offer(book, &mut offer, &key);
    offer
}

fn sign_offer(book: &[u8; 64], offer: &mut Offer, key: &SigningKey) {
    let [input, cached, output] = offer.prices.map(u64::to_be_bytes);
    let preimage = [
        b"tee-market/v3/offer\0".as_slice(),
        book,
        &offer.wallet_pubkey,
        &input,
        &cached,
        &output,
        &[offer.provider.len() as u8],
        offer.provider.as_bytes(),
        &offer.context_length.to_be_bytes(),
        &offer.add_slots.to_be_bytes(),
        &offer.slot_backing.to_be_bytes(),
        &offer.expires_at.to_be_bytes(),
        &offer.boost[0].to_be_bytes(),
        &offer.boost[1].to_be_bytes(),
        &offer.signed_at.to_be_bytes(),
    ]
    .concat();
    offer.offer_sig = key.sign(&Sha256::digest(&preimage)).to_bytes();
}

/// B1, B2: the seller's registration and the stored offer with its original `sell` input.
fn store(chain: &Recorder, offer: &Offer) {
    store_in(chain, &book(), offer)
}

/// As `store`, in the Book `book`.
fn store_in(chain: &Recorder, book: &[u8; 64], offer: &Offer) {
    let registration = json!({"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(TLS),"expires_at":NOW + 1000});
    chain.push(offer.seller_wallet, "tee.registration", registration);
    let registration = [
        &offer.miner_pubkey[..],
        &offer.tls_spki_sha256,
        &[2],
        &[9; 32],
        &(NOW - 100).to_le_bytes(),
        &(NOW + 1000).to_le_bytes(),
    ]
    .concat();
    let [input, cached, output] = offer.prices.map(u64::to_le_bytes);
    let fields = [
        &offer.wallet_pubkey[..],
        &registration,
        &input,
        &cached,
        &output,
        &(offer.provider.len() as u32).to_le_bytes(),
        offer.provider.as_bytes(),
        &offer.context_length.to_le_bytes(),
        &offer.add_slots.to_le_bytes(),
        &offer.slot_backing.to_le_bytes(),
        &offer.expires_at.to_le_bytes(),
        &offer.boost[0].to_le_bytes(),
        &offer.boost[1].to_le_bytes(),
        &offer.signed_at.to_le_bytes(),
        &offer.offer_sig,
    ]
    .concat();
    let sell = [&(fields.len() as u32).to_le_bytes()[..], &fields].concat();
    let prices: Vec<u8> = offer.prices.iter().flat_map(|p| p.to_be_bytes()).collect();
    let stored = json!({"seller_wallet":hex::encode(offer.seller_wallet),
        "wallet_pubkey":hex::encode(offer.wallet_pubkey),"miner_pubkey":hex::encode(offer.miner_pubkey),
        "tls_spki_sha256":hex::encode(offer.tls_spki_sha256),
        "prices":hex::encode(prices),"provider":hex::encode(digest(&offer.provider)),
        "context_length":offer.context_length,"signed_at":offer.signed_at,
        "offer_sig":hex::encode(offer.offer_sig),"expires_at":offer.expires_at,
        "input":hex::encode(sell)});
    chain.push(*book, "tee.offer.stored", stored);
}

async fn client(chain: &Arc<Recorder>, disk: &Path) -> Client {
    start(chain.clone(), disk).await
}

async fn start(wallet: Arc<dyn Wallet>, disk: &Path) -> Client {
    let fees = Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: INVOICE_REPORT,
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

/// B4, G8: one fully funded request at the opening terms (closing 1200 s, idle 3600 s,
/// commission 50 bp).
fn minimum(offer: &Offer) -> u128 {
    let worst = crate::reserve(offer.prices, offer.context_length, None);
    worst
        + economics::commission_for(worst, 50)
        + economics::request_payout_funding(worst)
        + economics::deal_network_fee(1200, 3600)
        + INVOICE_REPORT
}

/// B4: the seller wallet and the expected prices and context length of the `order` fields.
fn ordered(fields: &[u8]) -> ([u8; 64], [u64; 3], u32) {
    let seller = fields[..64].try_into().unwrap();
    let at = 64 + 4 + 32 + 32 + 32;
    let price =
        |i: usize| u64::from_le_bytes(fields[at + 8 * i..at + 8 * i + 8].try_into().unwrap());
    let length = u32::from_le_bytes(fields[at + 24..at + 28].try_into().unwrap());
    (seller, [price(0), price(1), price(2)], length)
}

/// The C9 purchase modes (direct selection, manual funding) of explicit purchases.
const AA: Option<(bool, bool)> = Some((false, false));
const DA: Option<(bool, bool)> = Some((true, false));
const AM: Option<(bool, bool)> = Some((false, true));
const DM: Option<(bool, bool)> = Some((true, true));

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
    let open = buyer.open(terms, book(), kept);
    // A closed port: the seller does not answer.
    *open.at.lock().unwrap() = "127.0.0.1:1".into();
    buyer.sessions.lock().unwrap().insert(key, open);
    chain.push(STREAM, "tee.stream.funded", json!({}));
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
    let [input, cached, output] = offer.prices;
    let length = u64::from(offer.context_length);
    for value in [input, cached, output, length, 1200, 3600, 50, 1] {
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
        assert_eq!(shown.prices, offer.prices);
        assert_eq!(shown.context_length, 4096);
        assert_eq!(shown.expires_at, offer.expires_at);
        assert_eq!(shown.slots, 3);
        assert!(!shown.protected);
    }
    assert!(chain.sends().is_empty());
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
    assert_eq!(ordered(fields), ([2; 64], dear.prices, 4096));
    let native = economics::deal_network_fee(1200, 3600);
    assert_eq!(*value, native + 2 * (minimum(&dear) - native) + BOOK_FEE);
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
    let direct = Selection::Direct(Box::new(withdrawn));
    let refused = client
        .buy(MODEL, direct, Funding::Manual(u128::MAX - BOOK_FEE))
        .await;
    assert_eq!(refused.err(), Some(Error::Unavailable));
    // An offer of another model is no offer of this one, also when the application names that
    // model in the offer it read and the other model's Book has an equal offer of that seller.
    let other_book = k1::book(&packages(), &[8; 32], "other");
    store_in(
        &chain,
        &other_book,
        &offer_in(&other_book, 2, 2_000_000, NOW - 10),
    );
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
    assert_eq!(*value, amount + BOOK_FEE);
}

/// C10: a manually funded deal gets no automatic `next`, while an automatically funded deal
/// with the same balance does.
#[tokio::test]
async fn sdk_a_manually_funded_deal_gets_no_automatic_top_up() {
    for (session, purchase, top_up) in [("am01", AM, false), ("aa01", AA, true)] {
        let disk = tempfile::tempdir().unwrap();
        let (chain, _, dear) = chain();
        *chain.balance.lock().unwrap() = Some(0);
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
        *chain.balance.lock().unwrap() = Some(0);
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
        let open = buyer.open(terms(&records[0].keys, &dear), book(), records[0].clone());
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
    assert_eq!(*value, 1234 + BOOK_FEE);
    assert_eq!(client.fund(&session, 1).await, Err(Error::Pending));
    assert_eq!(client.fund(&session, 0).await, Err(Error::Invalid));
    // G11, C9: the pending `next` is on the deal's record, so a restart still waits for its
    // outcome: the client that the record opens refuses another `next`.
    let records = Kept::read(disk.path());
    assert_eq!(records[0].topped, Some((1, Some(1))));
    let restarted = Arc::new(self::client(&chain, disk.path()).await);
    let open = restarted
        .buyer()
        .open(terms(&records[0].keys, &dear), book(), records[0].clone());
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
    chain.push(STREAM, "tee.stream.closing", json!({"ends_at": NOW + 10}));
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

    publish_deployment(&chain, &lazy.terms);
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
    chain.push(STREAM, "tee.stream.closing", json!({"ends_at": NOW + 10}));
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
    let worst = economics::worst_reserve(
        &tee_market_api::Prices {
            input: dear.prices[0],
            cached: dear.prices[1],
            output: dear.prices[2],
        },
        dear.context_length,
    )
    .unwrap();
    let least =
        economics::checked_min_manual_order_money(worst, 50, 1200, 3600, INVOICE_REPORT).unwrap();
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
    assert_eq!(ordered(fields), ([2; 64], dear.prices, 4096));
    assert_eq!(*value, least + BOOK_FEE);
}

/// C2, G11: a direct order that the Book refuses after it went out (the wallet's
/// `tee.call.failed` of its nonce) fails the purchase; no other offer is ordered and the
/// order's C9 record goes.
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
        assert_eq!(buying.await.unwrap(), Err(Error::Failed));
        assert_eq!(chain.sends().len(), 1);
        assert!(Kept::read(disk.path()).is_empty());
    }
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
    assert_eq!(ordered(&sends[1].2), ([2; 64], dear.prices, 4096));
}

/// G6: a manual amount whose sum with the Book's tariff exceeds u128 is refused before any record
/// or send, in `buy`, in the order itself and in `fund`, and leaves no pending funding behind; the
/// largest amount that fits is sent exactly.
#[tokio::test]
async fn sdk_a_manual_amount_beyond_u128_is_refused_before_any_send() {
    let largest = u128::MAX - BOOK_FEE;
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
    for amount in [largest + 1, u128::MAX] {
        assert_eq!(client.fund(&session, amount).await, Err(Error::Invalid));
    }
    assert!(chain.sends().is_empty());
    // No pending funding is left: the largest amount goes out at once, exactly.
    let funding = {
        let (client, session) = (client.clone(), session.clone());
        tokio::spawn(async move { client.fund(&session, largest).await })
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

/// C1, B5, W3: an order that the Book opened as an extended deal consumes a slot of its offer like
/// a deployed one, and an offer whose seller has a later registration with another TLS hash is no
/// longer listed.
#[tokio::test]
async fn sdk_listing_counts_extended_deals_and_the_latest_registration() {
    use tee_market_api::{Address, CoveredTerms, Prices, Seller, StreamTerms};
    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
    let client = client(&chain, disk.path()).await;
    assert_eq!(info(&client, 2).await.slots, 3);
    let s1 = StreamTerms {
        model_hash: Sha256::digest(MODEL).into(),
        buyer_wallet: Address([0x77; 64]),
        buyer_pubkey: [0x78; 32],
        buyer_box_pubkey: [0x79; 32],
        seller: Seller {
            wallet: Address(dear.seller_wallet),
            miner_pubkey: dear.miner_pubkey,
            tls_spki_sha256: dear.tls_spki_sha256,
            prices: Prices {
                input: dear.prices[0],
                cached: dear.prices[1],
                output: dear.prices[2],
            },
            context_length: dear.context_length,
            provider: dear.provider.as_bytes().to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
        commission_bp: 50,
        deal_money: 1_000_000,
        handover_backing: dear.slot_backing,
        protected: None,
        covered: Some(CoveredTerms {
            lease: Address([0x7a; 64]),
            beneficiary: Address([0x7b; 64]),
            authorization_id: [0x7c; 32],
            referral_bp: 0,
            lease_ends_at: NOW + 1000,
        }),
    };
    let init = tee_market_api::k1::stream_init(&s1);
    let mut stream = book();
    stream[32..].fill(0x7d);
    chain.push(
        book(),
        "tee.stream.extended",
        json!({"counter":1,"init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "mask":2,"stream":hex::encode(stream),"s1":hex::encode(&init)}),
    );
    assert_eq!(info(&client, 2).await.slots, 2);
    let registration = json!({"miner_pubkey":hex::encode(cheap.miner_pubkey),
        "tls_spki_sha256":hex::encode([0x99; 32]),"expires_at":NOW + 1000});
    chain.push(cheap.seller_wallet, "tee.registration", registration);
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
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &kept.keys, 2),
    );
    assert!(within(purchase).await.unwrap().is_none());
}

#[tokio::test]
async fn fresh_reader_uses_native_slots_after_an_extended_init_was_reclaimed() {
    use std::collections::BTreeMap;
    use tee_market_api::{Address, Encode, Registration, StoredOffer};

    let disk = tempfile::tempdir().unwrap();
    let (chain, cheap, dear) = chain();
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
    let mut state = crate::read_book_state(&book_data(Vec::new())).unwrap();
    state.init.model_hash = Sha256::digest(MODEL).into();
    for (offer, remaining_slots) in [(&cheap, 3), (&dear, 2)] {
        state.offers.push(StoredOffer {
            seller_wallet: Address(offer.seller_wallet),
            provider_id: digest(&offer.provider),
            wallet_pubkey: offer.wallet_pubkey,
            registration: Registration {
                miner_pubkey: offer.miner_pubkey,
                tls_spki_sha256: offer.tls_spki_sha256,
                platform: 2,
                issued_at: NOW - 100,
                expires_at: NOW + 1000,
                release_id: [9; 32],
            },
            offer: tee_market_api::Offer {
                prices: tee_market_api::Prices {
                    input: offer.prices[0],
                    cached: offer.prices[1],
                    output: offer.prices[2],
                },
                provider: offer.provider.as_bytes().to_vec(),
                context_length: offer.context_length,
            },
            signed_at: offer.signed_at,
            offer_sig: offer.offer_sig,
            expires_at: offer.expires_at,
            funds: offer.slot_backing * u128::from(remaining_slots),
            eligible: true,
            stored_at: NOW,
            slot_backing: offer.slot_backing,
            remaining_slots,
            replay_horizon: 0,
            protected: None,
        });
    }
    *chain.book_state.lock().unwrap() =
        Some([vec![tee_market_api::ROLE_BOOK], state.to_bytes()].concat());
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
        BTreeMap::from([(cheap.seller_wallet, 3), (dear.seller_wallet, 2)])
    );
}

#[tokio::test]
async fn covered_deployment_retries_missing_s1_and_counts_its_slot() {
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
    let unresolved = running.offers(MODEL).await;
    *chain.book_state.lock().unwrap() = Some(book_data(tee_market_api::book::stream_init_records(
        stream[32..].try_into().unwrap(),
        1,
        &init,
    )));
    assert_eq!(
        within(waiter).await.unwrap(),
        crate::compact_terms(stream, 1, &s1)
    );
    assert!(!unresolved
        .offers
        .iter()
        .any(|entry| entry.seller_wallet == dear.seller_wallet));
    assert_eq!(info(&running, 2).await.slots, 2);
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
        assert!(poll_once(second.as_mut()).await.is_pending());
        first.abort();
        assert!(first.await.is_err());
        assert!(poll_once(second.as_mut()).await.is_pending());
        assert_eq!(orders(&chain).len(), 1);

        if deployed {
            let kept = Kept::read(disk.path()).pop().unwrap();
            let terms = original_terms(&kept.keys, &cheap);
            publish_deployment(&chain, &crate::compact_terms(STREAM, 1, &terms).unwrap());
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
        publish_deployment(&chain, &open.terms);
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

fn publish_deployment(chain: &Recorder, compact: &[u8]) {
    chain.push(
        book(),
        "tee.stream.deployed",
        json!({"terms":hex::encode(&compact[32..])}),
    );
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
    let deal = client.buyer().open(compact, book(), kept);
    *deal.at.lock().unwrap() = "127.0.0.1:1".into();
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
        publish_deployment(&chain, &open.terms);
    }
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
        json!({"ends_at":NOW - 1}),
    );
    let restarted = client(&chain, disk.path()).await;
    let sends = within(chain.sent(2)).await;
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
        publish_deployment(&chain, &open.terms);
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

#[tokio::test]
async fn review_buyer_recovers_keyless_closure_after_an_empty_first_read() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let stream = observed_stream();
    let mut compact = terms(&Keys::fresh(), &dear);
    compact[..64].copy_from_slice(&stream);
    publish_deployment(&chain, &compact);
    chain.push(stream, "tee.stream.closing", json!({"ends_at":NOW - 1}));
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
    let compact = terms(&kept.keys, &offer(2, 2_000_000, NOW - 10));
    publish_deployment(&chain, &compact);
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
    let mut money = crate::Money::new([1_000_000; 3], 1, 50, [1200, 3600], &Fees::MARKET);
    money.ready = true;
    money.balance = u128::MAX;
    assert_eq!(money.top_up(1), None);
    money.balance = 0;
    money.open.extend([(1, u128::MAX), (2, 1)]);
    assert_eq!(money.top_up(1), None);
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
    use tee_market_api::{Address, Prices, Seller, StreamTerms};
    StreamTerms {
        model_hash: digest(MODEL),
        buyer_wallet: Address(WALLET),
        buyer_pubkey: keys.sign.verifying_key().to_bytes(),
        buyer_box_pubkey: keys.box_public,
        seller: Seller {
            wallet: Address(offer.seller_wallet),
            miner_pubkey: offer.miner_pubkey,
            tls_spki_sha256: offer.tls_spki_sha256,
            prices: Prices {
                input: offer.prices[0],
                cached: offer.prices[1],
                output: offer.prices[2],
            },
            context_length: offer.context_length,
            provider: offer.provider.as_bytes().to_vec(),
        },
        closing_s: 1200,
        stream_idle_s: 3600,
        commission_bp: 50,
        deal_money: 1,
        handover_backing: offer.slot_backing,
        protected: None,
        covered: None,
    }
}

fn signed_handover(stream: [u8; 64], keys: &Keys, seller: u8) -> Value {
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
    let ciphertext = tx.seal(b"127.0.0.1:8701", b"").unwrap();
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
            publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
            let closing = |ends_at| SessionState::Closing {
                stream,
                prices: dear.prices,
                ends_at,
            };
            until(&client, id, closing(None)).await;
            assert_eq!(within(chain.sent(2)).await[1].1, "stream.close");
            chain.push(stream, "tee.stream.closing", json!({"ends_at":NOW + 1200}));
            until(&client, id, closing(Some(NOW + 1200))).await;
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
            prices: dear.prices,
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
        *chain.balance.lock().unwrap() = Some(0);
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
    let closed = json!({"stream":stream,"n":1,"status":1,"code":200,"input":9,"cached":2,"output":4,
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
    let client = client(&chain, disk.path()).await;
    let record = client.records().unwrap().remove(0);
    assert_eq!((record.id.as_str(), record.request), ("own", request));
    assert_eq!(record.usage, RecordedUsage::Lost);
    assert_eq!((record.certified, record.paid), (Some([9, 2, 4]), Some(8)));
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
    let short = |value| Error::NoFunds {
        needed: value + BOOK_FEE,
        balance: 3,
    };
    assert_eq!(buy().await, Err(short(money)));
    assert_eq!(client.fund(&session, 5).await, Err(short(5)));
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
    assert_eq!(within(chain.sent(1)).await[0].3, 5 + BOOK_FEE);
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
    publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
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
        publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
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
    publish_deployment(&chain, &crate::compact_terms(stream, 2, &s1).unwrap());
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
        publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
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
            chain.push(stream, "tee.stream.closing", json!({"ends_at":NOW + 10}));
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
    let running = client(&chain, disk.path()).await;
    let open = observed_deal(&running, disk.path(), "closing", &dear, DM);
    running
        .close(&running.session("closing", MODEL).unwrap())
        .unwrap();
    within(chain.sent(1)).await;
    running.shutdown();
    publish_deployment(&chain, &open.terms);
    chain.push(
        observed_stream(),
        "tee.stream.closing",
        json!({"ends_at":NOW - 1}),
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
        publish_deployment(&chain, &open.terms);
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
    publish_deployment(&chain, &open.terms);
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
    publish_deployment(&chain, &open.terms);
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
    publish_deployment(&chain, &open.terms);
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
    publish_deployment(&chain, &open.terms);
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
    publish_deployment(&chain, &open.terms);
    chain.push(
        stream,
        "tee.stream.handover",
        signed_handover(stream, &open.deal.keys, 2),
    );
    chain.push(stream, "tee.stream.funded", json!({}));
    let buyer = running.buyer().clone();
    let view = buyer.read().await;
    *chain.balance.lock().unwrap() = Some(0);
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
    publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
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
    *chain.balance.lock().unwrap() = Some(0);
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
/// opens to an ASCII `<host>:8701` endpoint. A correctly signed handover whose ciphertext the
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
    publish_deployment(&chain, &crate::compact_terms(stream, 1, &s1).unwrap());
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
        // Opens, but to an address that is not `<host>:8701`.
        (handover(b"127.0.0.1:8700", |_| ()), "endpoint"),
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

#[tokio::test]
async fn automatic_funding_rechecks_closing_after_reading_the_balance() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, dear) = chain();
    let running = client(&chain, disk.path()).await;
    deal(&running, &chain, disk.path(), "funding", None, &dear);
    let buyer = running.buyer();
    let open = buyer.deal("funding", MODEL).unwrap();
    let view = buyer.read().await;
    *chain.balance.lock().unwrap() = Some(0);
    chain
        .hold_balance
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let funding = buyer.duties(&open, &view);
    tokio::pin!(funding);
    assert!(poll_once(funding.as_mut()).await.is_pending());
    within(chain.balance_started.notified()).await;
    let mut events = view.events.clone();
    events.push(Event {
        id: vec![0xff],
        source: STREAM,
        name: "tee.stream.closing".into(),
        data: json!({"ends_at":NOW + 10}),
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

    publish_deployment(&chain, &open.terms);
    chain.push(
        observed_stream(),
        "tee.stream.closing",
        json!({"ends_at":NOW - 1}),
    );
    let _restarted = client(&chain, disk.path()).await;
    assert_eq!(chain.sends().len(), 2);
    assert_eq!(chain.sends()[0], chain.sends()[1]);
}

fn book_data(retained: Vec<tee_market_api::book::RetainedBookRecord>) -> Vec<u8> {
    use tee_market_api::{BookInit, BookState, Decode, Encode, Reader};
    let state = BookState {
        init: BookInit::decode(&mut Reader::new(&[0; 4096])).unwrap(),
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
    publish_deployment(chain, &terms);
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

fn backed_offer(at: u64, expiry: u64) -> Offer {
    let mut offer = offer(1, 1_000, at);
    offer.expires_at = expiry;
    offer.slot_backing = economics::deal_network_fee(1200, 3600);
    sign_offer(&book(), &mut offer, &SigningKey::from_bytes(&[1; 32]));
    offer
}

#[tokio::test]
async fn frozen_backing() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    chain.events.lock().unwrap().retain(|e| e.source != book());
    store(&chain, &backed_offer(NOW - 1, NOW + 299));
    let running = client(&chain, disk.path()).await;
    let picked = info(&running, 1).await;
    chain.push(
        PARAMS,
        "tee.params.market",
        json!({"market":{"closing_s":1201,"stream_idle_s":3600,"commission_bp":50}}),
    );
    assert!(running.offers(MODEL).await.offers.is_empty());
    assert_eq!(
        running
            .buy(MODEL, Selection::Direct(Box::new(picked)), Funding::Auto)
            .await
            .err(),
        Some(Error::Unavailable)
    );
}

#[tokio::test]
async fn expired_replacement() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    chain.events.lock().unwrap().retain(|e| e.source != book());
    store(&chain, &backed_offer(NOW - 303, NOW - 3));
    chain.events.lock().unwrap().last_mut().unwrap().block_time = NOW - 302;
    store(&chain, &backed_offer(NOW - 1, NOW + 299));
    let running = client(&chain, disk.path()).await;
    assert_eq!(info(&running, 1).await.slots, 3);
    store(&chain, &backed_offer(NOW, NOW + 300));
    assert_eq!(info(&running, 1).await.slots, 6);
}

/// C8: a second program on the state of a running one is refused before it reads a deal. A start removes
/// the wallet key that a killed program left in its key directory.
#[tokio::test]
async fn a_second_start_on_one_state_is_refused() {
    let state = tempfile::tempdir().unwrap();
    let config = Config {
        network_dir: state.path().join("no network"),
        wallet_key: "key".into(),
        state: state.path().into(),
        key_dir: state.path().into(),
    };
    let running = std::fs::File::create(state.path().join("running.lock")).unwrap();
    running.lock().unwrap();
    let left = state.path().join(format!("key-{}", "0f".repeat(16)));
    std::fs::write(&left, "a key").unwrap();
    let refused = Client::open(&config, &[], true).await.err().unwrap();
    let text = "another running program uses the state";
    assert!(refused.starts_with(text), "{refused}");
    drop(running);
    // The state is free again: the start goes on to the missing network.
    let failed = Client::open(&config, &[], true).await.err().unwrap();
    assert!(!failed.starts_with(text), "{failed}");
    assert!(!left.exists());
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
