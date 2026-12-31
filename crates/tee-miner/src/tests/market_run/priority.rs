//! Spec §7.1: scoped schedules over the Market/Sandbox stand.

use super::super::router::{self, Provider, Step};
use super::*;
use std::collections::BTreeSet;
use tee_market_api::{Decode as _, Rates};
use tee_miner_provider_api::prices::PriceList as _;

const WATCHDOG: Duration = Duration::from_secs(240);
const A: &str = "priority A";
const B: &str = "priority B";
const API_MODEL: &str = "deepseek/deepseek-chat-v3.1";
// M G6 fixes the ordinary Book tariff for W1 order and sell.
const BOOK_TARIFF: u128 = 10_000_000;
type FirstStream = (Vec<u8>, reqwest::Response, ReceivedReceipt);
/// An order selection: book, fields and value.
type Selection = ([u8; 64], Vec<u8>, u128);

pub(super) struct ReceivedReceipt {
    id: String,
    result: tokio::sync::watch::Receiver<Option<crate::crypto::Envelope>>,
}

impl ReceivedReceipt {
    pub(super) fn from_response(miner: &Miner, response: &reqwest::Response, case: &str) -> Self {
        let id = response
            .headers()
            .get("miner-request-id")
            .and_then(|header| header.to_str().ok())
            .unwrap_or_else(|| panic!("{case} INCONCLUSIVE: no original miner request id"))
            .to_owned();
        let records = miner.records.lock().unwrap();
        let record = records.entries.get(&id).unwrap_or_else(|| {
            panic!("{case} INCONCLUSIVE: original receipt {id} unavailable at first content")
        });
        assert_eq!(record.tool.as_deref(), Some("seller"));
        Self {
            id,
            result: record.result.clone(),
        }
    }

    async fn certificate(mut self, sign: [u8; 32], case: &str) -> Value {
        let envelope = watch(case, "original miner receipt completion", async {
            loop {
                if let Some(envelope) = self.result.borrow_and_update().as_ref() {
                    return Some(serde_json::to_value(envelope).unwrap());
                }
                self.result.changed().await.ok()?;
            }
        })
        .await
        .unwrap_or_else(|| {
            panic!(
                "{case} INCONCLUSIVE: original receipt {} did not complete",
                self.id
            )
        });
        let receipt = verify_envelope(envelope, sign, b"tee-miner/v1/receipt\0").1;
        assert_eq!(receipt["request_id"], self.id);
        assert_eq!(receipt["tool"], "seller");
        receipt["certificate"].clone()
    }
}

#[derive(Clone)]
struct Order {
    book: [u8; 64],
    fields: Vec<u8>,
    value: u128,
    nonce: Option<u64>,
}

/// Keep the original B4 selection, W1 boundary and follower release separate.
pub(super) struct OrderGate {
    selections: Mutex<Vec<Selection>>,
    orders: Mutex<Vec<Order>>,
    selected: Notify,
    arrived: Notify,
    submit: Semaphore,
    release: Semaphore,
    opened: AtomicBool,
    hold_selection: bool,
    /// The next selection waits for `release_held`.
    hold_next: AtomicBool,
    holding: Notify,
}

impl OrderGate {
    pub(super) fn recording() -> Arc<Self> {
        let gate = Self::new(false);
        gate.open();
        gate
    }

    fn new(hold_selection: bool) -> Arc<Self> {
        Arc::new(Self {
            selections: Mutex::default(),
            orders: Mutex::default(),
            selected: Notify::new(),
            arrived: Notify::new(),
            submit: Semaphore::new(0),
            release: Semaphore::new(0),
            opened: false.into(),
            hold_selection,
            hold_next: false.into(),
            holding: Notify::new(),
        })
    }

    /// B4: every order that went out through this gate: book, fields and value.
    pub(super) fn selections(&self) -> Vec<Selection> {
        self.selections.lock().unwrap().clone()
    }

    pub(super) async fn selecting(&self, book: [u8; 64], fields: &[u8], value: u128) {
        let first = {
            let mut selections = self.selections.lock().unwrap();
            selections.push((book, fields.to_vec(), value));
            selections.len() == 1
        };
        println!(
            "priority B4 selected book={} fields={} value={value}",
            hex::encode(book),
            hex::encode(fields)
        );
        if first {
            self.selected.notify_one();
            if self.hold_selection {
                self.submit.acquire().await.unwrap().forget();
            }
        }
        if self.hold_next.swap(false, Ordering::SeqCst) {
            self.holding.notify_one();
            self.submit.acquire().await.unwrap().forget();
        }
    }

    /// Holds the next selected order before it goes out, until `release_held`.
    pub(super) fn hold_next(&self) {
        self.hold_next.store(true, Ordering::SeqCst);
    }

    /// Once the held order was selected.
    pub(super) async fn held(&self) {
        self.holding.notified().await;
    }

    pub(super) fn release_held(&self) {
        self.submit.add_permits(1);
    }

    /// G11: the W1 ingress nonce of the last order that went out.
    pub(super) fn last_nonce(&self) -> Option<u64> {
        self.orders.lock().unwrap().last()?.nonce
    }

    pub(super) async fn hold_handover(&self, events: &[Event]) {
        let stream = {
            let selections = self.selections.lock().unwrap();
            selections.first().and_then(|(book, selected, _)| {
                events.iter().find_map(|e| {
                    if e.source != *book || e.name != "tee.stream.deployed" {
                        return None;
                    }
                    let terms = ordinary_terms(*book, &e.data)?;
                    (terms[192..256] == selected[100..164])
                        .then(|| <[u8; 64]>::try_from(&terms[..64]).unwrap())
                })
            })
        };
        if let Some(stream) = stream {
            if events
                .iter()
                .any(|e| e.source == stream && e.name == "tee.stream.handover")
            {
                if !self.opened.load(Ordering::SeqCst) {
                    let permit = self.release.acquire().await.unwrap();
                    drop(permit);
                }
                println!(
                    "priority buyer follower receives S9 for {}",
                    hex::encode(stream)
                );
            }
        }
    }

    pub(super) async fn submitted(
        &self,
        book: [u8; 64],
        fields: Vec<u8>,
        value: u128,
        nonce: Option<u64>,
    ) {
        println!(
            "priority W1 submitted book={} nonce={nonce:?} value={value}",
            hex::encode(book)
        );
        let first = {
            let mut orders = self.orders.lock().unwrap();
            orders.push(Order {
                book,
                fields,
                value,
                nonce,
            });
            orders.len() == 1
        };
        if first {
            self.arrived.notify_one();
            let permit = self.release.acquire().await.unwrap();
            drop(permit);
        }
    }

    fn open(&self) {
        self.opened.store(true, Ordering::SeqCst);
        self.release.add_permits(1);
    }
}

pub(super) struct RentalGate {
    round: AtomicU64,
    milestones: [[std::sync::OnceLock<[u8; 64]>; 7]; 2],
    changed: Notify,
    release: Semaphore,
    output: Notify,
}

impl RentalGate {
    pub(super) fn start_round(&self, round: u64) {
        self.round.store(round - 1, Ordering::SeqCst);
    }

    pub(super) fn observed(&self, index: usize, stage: &str, order: &[u8; 64]) {
        let round = usize::try_from(self.round.load(Ordering::SeqCst)).unwrap();
        if self.milestones[round][index].set(*order).is_ok() {
            println!(
                "Sandbox round {} {stage}: {}",
                round + 1,
                hex::encode(order)
            );
            self.changed.notify_one();
        }
    }

    pub(super) async fn delivered(&self, order: &[u8; 64]) {
        self.observed(3, "verified Sandbox connected", order);
        self.release.acquire().await.unwrap().forget();
    }

    async fn wait_through(
        &self,
        case: &str,
        round: usize,
        limit: usize,
    ) -> Result<(), &'static str> {
        for (index, stage) in [
            "native prefund",
            "order creation",
            "native Delivery",
            "verified connection",
            "workload stdout",
            "native close and refund",
            "daughter teardown",
        ]
        .into_iter()
        .take(limit)
        .enumerate()
        {
            let observation = tokio::time::timeout(WATCHDOG, async {
                loop {
                    let changed = self.changed.notified();
                    if let Some(order) = self.milestones[round][index].get() {
                        assert_eq!(
                            self.milestones[round][0].get(),
                            Some(order),
                            "{case} FAIL_TEST: different Sandbox order at {stage}"
                        );
                        break;
                    }
                    changed.await;
                }
            })
            .await;
            if observation.is_err() {
                return Err(stage);
            }
        }
        Ok(())
    }

    pub(super) fn workload(&self) {
        self.output.notify_one();
    }
}

#[derive(Default)]
pub(super) struct SellerReads {
    enabled: AtomicBool,
    observed: Mutex<ViewReads>,
    changed: Notify,
}

#[derive(Default)]
struct ViewReads {
    block_ms: u64,
    newer_at: Option<Instant>,
    applied_clock: Option<(u64, Instant)>,
    view_task: Option<tokio::task::Id>,
    handover: BTreeSet<[u8; 64]>,
    balances: BTreeMap<[u8; 64], (Option<u128>, u64)>,
    applied: BTreeMap<[u8; 64], (Option<u128>, u64)>,
    invoices: BTreeMap<([u8; 64], u64), Vec<Value>>,
    request_reads: Vec<([u8; 64], &'static str)>,
}

impl SellerReads {
    pub(super) fn start(&self) {
        self.enabled.store(true, Ordering::SeqCst);
    }

    pub(super) fn active(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub(super) fn batch(&self, batch: &ChainUpdate) {
        if self.enabled.load(Ordering::SeqCst) {
            let mut observed = self.observed.lock().unwrap();
            if batch.block_time_ms > observed.block_ms {
                observed.block_ms = batch.block_time_ms;
                observed.newer_at = Some(Instant::now());
            }
            observed.handover.extend(
                batch
                    .events
                    .iter()
                    .filter(|e| e.name == "tee.stream.handover")
                    .map(|e| e.source),
            );
        }
    }

    pub(super) fn balance(&self, stream: [u8; 64], balance: Option<u128>) {
        if self.enabled.load(Ordering::SeqCst) {
            let mut observed = self.observed.lock().unwrap();
            if observed.view_task != tokio::task::try_id() {
                observed.request_reads.push((stream, "balance"));
                return;
            }
            if observed.handover.contains(&stream) {
                let timestamp = observed.block_ms;
                observed.balances.insert(stream, (balance, timestamp));
            }
        }
    }

    pub(super) fn finished_batch(&self) {
        if self.enabled.load(Ordering::SeqCst) {
            let mut observed = self.observed.lock().unwrap();
            if let Some(task) = tokio::task::try_id() {
                if *observed.view_task.get_or_insert(task) != task {
                    return;
                }
            }
            let balances = std::mem::take(&mut observed.balances);
            observed.applied.extend(balances);
            observed.applied_clock = observed.newer_at.map(|at| (observed.block_ms, at));
            self.changed.notify_one();
        }
    }

    pub(super) fn terminal_send(&self, call: &WalletCall) {
        if self.enabled.load(Ordering::SeqCst) && call.method == "invoice" {
            let bytes = hex::decode(call.body["list"].as_str().expect("G12 list")).unwrap();
            let list = tee_market_api::InvoiceList::from_bytes(&bytes).unwrap();
            assert!(list.valid_numbers());
            let mut observed = self.observed.lock().unwrap();
            for row in list.rows {
                observed
                    .invoices
                    .entry((call.to, row.n))
                    .or_default()
                    .push(call.body.clone());
            }
        }
    }

    async fn covered(&self, stream: [u8; 64], minimum: u128, case: &str) -> (u64, Instant) {
        watch(
            case,
            "seller background observed S9 and funded balance",
            async {
                loop {
                    let changed = self.changed.notified();
                    let observation = {
                        let observed = self.observed.lock().unwrap();
                        observed
                            .applied
                            .get(&stream)
                            .copied()
                            .zip(observed.applied_clock)
                    };
                    if let Some(((Some(funds), time), (_, newest))) = observation
                        .filter(|((funds, _), _)| funds.is_some_and(|funds| funds >= minimum))
                    {
                        println!(
                            "{case} background stream={} balance={funds} block_ms={time}",
                            hex::encode(stream)
                        );
                        return (time, newest);
                    }
                    changed.await;
                }
            },
        )
        .await
    }
}

pub(super) fn coverage(terms: &[u8], rates: &Rates, stand: &Stand) -> (u128, Duration) {
    let word = |at| u64::from_be_bytes(terms[at..at + 8].try_into().unwrap());
    // G3 and G8 for this exact body (empty messages and no max_tokens),
    // settled predecessors and no retained seller backing after S9.
    let reserve = u128::from(rates.context_length())
        .checked_mul(u128::from(dearest(rates)))
        .unwrap()
        .div_ceil(1_000_000);
    let commission = reserve
        .checked_mul(u128::from(word(320)))
        .unwrap()
        .div_ceil(10_000);
    let payout = stand.fee("payout");
    let protected_close = payout + stand.fee("final_close");
    let total = protected_close + reserve + commission + if reserve == 0 { 0 } else { payout };
    // P10: the seller's silence of 1,200 s (S5) less the 300 s in which a wallet message can run.
    (total, Duration::from_secs(900))
}

pub(super) async fn admission_view(
    stand: &Stand,
    chain: &Link,
    clock: &fixture::FakeClock,
    case: &str,
    stream: [u8; 64],
    terms: &[u8],
    rates: &Rates,
) {
    let (funding, lag_bound) = coverage(terms, rates, stand);
    let (time, newer_at) = chain.observations.covered(stream, funding, case).await;
    assert!(
        clock.now_ms() >= time,
        "{case} INCONCLUSIVE: no guest synchronization to background block {time}"
    );
    assert!(
        newer_at.elapsed() <= lag_bound,
        "{case} INCONCLUSIVE: P10 view too old for success at release"
    );
    println!("{case} admission release stream={} required_gross={funding} applied_block_ms={time} view_lag_ms={}",
        hex::encode(stream), newer_at.elapsed().as_millis());
}

async fn watch<F: std::future::Future>(case: &str, point: &str, future: F) -> F::Output {
    tokio::time::timeout(WATCHDOG, future)
        .await
        .unwrap_or_else(|_| panic!("{case} INCONCLUSIVE: watchdog before {point}"))
}

/// The programs' pauses use Tokio time. The blocking
/// watchdog keeps the current-thread clock from auto-advancing while actual
/// sockets and the Sandbox workload are pending.
async fn controlled_time<F: std::future::Future>(case: &str, work: F) -> F::Output {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (alarm, expired) = tokio::sync::oneshot::channel();
    tokio::time::pause();
    let watchdog = tokio::task::spawn_blocking(move || {
        if matches!(
            wait.recv_timeout(WATCHDOG),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            let _ = alarm.send(());
        }
    });
    let result = tokio::select! {
        outcome = work => Some(outcome),
        _ = expired => None,
    };
    tokio::time::resume();
    drop(release);
    watchdog.await.unwrap();
    result.unwrap_or_else(|| {
        panic!("{case} INCONCLUSIVE: watchdog during controlled first-call overlap")
    })
}

fn rates_digest(rates: &Rates) -> [u8; 32] {
    Sha256::digest(rates.to_bytes()).into()
}

pub(super) fn open_offer(event: &Event) -> Option<Offer> {
    let source = &event.data;
    let data = |name: &str| hex::decode(source[name].as_str()?).ok();
    let endpoint = profile_of(MODEL);
    let list = data("list")?;
    let mut reader = tee_market_api::Reader::new(&list);
    let rates: Rates = reader.get().ok()?;
    let text = reader.bytes(reader.remaining()).ok()?.to_vec();
    if rates.text_sha256 != Sha256::digest(&text)[..] {
        return None;
    }
    let offer = Offer {
        seller_wallet: data("seller_wallet")?.try_into().ok()?,
        miner_pubkey: data("miner_pubkey")?.try_into().ok()?,
        tls_spki_sha256: data("tls_spki_sha256")?.try_into().ok()?,
        rates,
        text,
        ordered: 0,
        provider: endpoint.to_owned(),
        expires_at: source["expires_at"].as_u64()?,
        signed_at: source["signed_at"].as_u64()?,
        protected: None,
    };
    (source["endpoint"] == endpoint
        && source["provider"] == hex::encode(Sha256::digest(endpoint))
        && data("rates_sha256")? == rates_digest(&offer.rates)[..]
        && offer.rates.valid())
    .then_some(offer)
}

/// B2: a stored offer of a market run with the endpoint of its part, as the reader gives it.
#[test]
fn a_recorded_stored_offer_opens() {
    let mut recorded = json!({
        "expires_at": 1798411170,
        "endpoint": "https://bench.example/v1",
        "miner_pubkey": "2f63cc03cb2278c959880671f162a8f19757aaf29819c57ef75eea61521924ec",
        "provider": "cd390b7aea7e6f9f17a3b7f99e2df6c3cf030c220c6c5df8c431f0153d327ed4",
        "seller_wallet": "366956a783434da717573d566849aa7dde9ddc84b9e24f7c99d43308ad1bf85b366956a783434da717573d566849aa7dde9ddc84b9e24f7c99d43308ad1bf85b",
        "signed_at": 1798324821,
        "tls_spki_sha256": "e74bdeaa31bd4016d35889d386abc3a268cbb1222f95b9903a2ba612185eee59"
    });
    let rates = buyer::one_row([1_000_000, 250_000, 2_000_000], 4096).to_bytes();
    recorded["rates_sha256"] = json!(hex::encode(Sha256::digest(&rates)));
    recorded["list"] = json!(hex::encode([rates, buyer::LIST_TEXT.to_vec()].concat()));
    let mut event = Event {
        chain_order: String::new(),
        id: vec![1],
        source: hex::decode(concat!(
            "603788676564df546754bf127ffbb78661b5e4015045798b7e448a302898e3a4",
            "603788676564df546754bf127ffbb78661b5e4015045798b7e448a302898e3a4"
        ))
        .unwrap()
        .try_into()
        .unwrap(),
        name: "tee.offer.stored".into(),
        data: recorded.clone(),
        block_time: 0,
    };
    let offer = open_offer(&event).expect("the recorded offer opens");
    assert_eq!(offer.signed_at, recorded["signed_at"]);
    assert_eq!(offer.expires_at, recorded["expires_at"]);
    for (field, other) in [
        ("miner_pubkey", json!("00")),
        ("tls_spki_sha256", json!("00")),
        ("provider", json!("00")),
        ("list", json!("00")),
        ("rates_sha256", json!("00")),
        ("seller_wallet", json!("00")),
        ("signed_at", json!("1")),
        ("expires_at", json!("1")),
        ("endpoint", json!("https://other.example/v1")),
    ] {
        event.data = recorded.clone();
        event.data[field] = other;
        assert!(open_offer(&event).is_none(), "{field}");
    }
}

fn ordinary_terms(book: [u8; 64], data: &Value) -> Option<Vec<u8>> {
    let raw = hex::decode(data["terms"].as_str()?).ok()?;
    (raw.len() == 353 && raw[320] == 32).then(|| [&book[..32], &raw[..]].concat())
}

/// B2/B3/B5. Replay this fixture's ordinary pair in native event order.
/// Reject an unknown producer or an unexplained consumed allotment. The `sells` that the seller
/// program submitted hold the increment and the backing of each stored version.
fn allotment(
    events: &[Event],
    sells: &[super::SellSubmission],
    book: [u8; 64],
    seller: [u8; 64],
    sign: [u8; 32],
    now: u64,
) -> Result<Option<(Offer, u32)>, String> {
    let wallet = hex::encode(seller);
    let endpoint = hex::encode(Sha256::digest(profile_of(MODEL)));
    let mut live: Option<(Offer, Value, u32)> = None;
    for event in events.iter().filter(|e| e.source == book) {
        let data = &event.data;
        match event.name.as_str() {
            "tee.offer.stored" => {
                if data["seller_wallet"] != wallet || data["provider"] != endpoint {
                    return Err(format!("unresolved competing native offer: {data}"));
                }
                let candidate =
                    open_offer(event).ok_or_else(|| format!("unopened sell: {data}"))?;
                let sell = sells
                    .iter()
                    .find(|sell| sell.destination == book && sell.signed_at == candidate.signed_at);
                let sell = sell.ok_or_else(|| format!("no sell of this offer: {data}"))?;
                let added = u32::try_from(sell.offer["add_slots"].as_u64().unwrap()).unwrap();
                let backing = sell.offer["slot_backing"].clone();
                let previous = live
                    .take()
                    .filter(|(offer, ..)| offer.expires_at > event.block_time);
                let remaining = match previous {
                    Some((offer, backed, slots))
                        if candidate.signed_at > offer.signed_at && backing == backed =>
                    {
                        slots
                    }
                    Some(_) => return Err(format!("incompatible renewal: {data}")),
                    None => 0,
                };
                live = Some((
                    candidate.clone(),
                    backing,
                    remaining.checked_add(added).ok_or("allotment overflow")?,
                ));
            }
            "tee.offer.deleted"
                if data["seller_wallet"] == wallet && data["provider"] == endpoint =>
            {
                if live
                    .as_ref()
                    .is_some_and(|(offer, ..)| data["signed_at"] == offer.signed_at)
                {
                    live = None;
                }
            }
            "tee.stream.deployed" => {
                let terms = ordinary_terms(book, data).ok_or("unopened accepted order")?;
                if terms[64..128] == seller && terms[353..] == Sha256::digest(profile_of(MODEL))[..]
                {
                    if let Some((.., remaining)) = &mut live {
                        // B5 may emit deletion before the deployment event for
                        // the last slot; in that case deletion already removed it.
                        *remaining = remaining
                            .checked_sub(1)
                            .ok_or("accepted order without an allotment")?;
                    }
                }
            }
            _ => {}
        }
    }
    let live = live.map(|(offer, _, slots)| (offer, slots));
    Ok(live.filter(|(offer, slots)| {
        offer.expires_at > now && offer.miner_pubkey == sign && *slots > 0
    }))
}

fn observe_order(case: &str, order: &Order, book: [u8; 64], offer: &Offer) {
    // M G12: ordinary B4 binary input, no protected suffix in this scenario.
    let mut expected = offer.seller_wallet.to_vec();
    expected.extend(32_u32.to_le_bytes());
    expected.extend(Sha256::digest(offer.provider.as_bytes()));
    assert_eq!(
        order.fields.len(),
        217,
        "{case} FAIL_PRODUCT: ordinary B4 input width; fields={}",
        hex::encode(&order.fields)
    );
    expected.extend_from_slice(&order.fields[100..164]); // The actual two one-use public keys.
    expected.extend(offer.rates.to_bytes());
    assert_eq!(order.book, book, "{case} FAIL_PRODUCT: B4 destination");
    assert_eq!(
        order.fields, expected,
        "{case} FAIL_PRODUCT: B4 terms differ from signed offer"
    );
    println!(
        "{case} W1 nonce={:?} amount={} book={} fields={}",
        order.nonce,
        order.value,
        hex::encode(order.book),
        hex::encode(&order.fields)
    );
}

/// G3: the largest price of a token of `rates`.
fn dearest(rates: &Rates) -> u64 {
    rates.lines.iter().map(|line| line.price).max().unwrap()
}

fn ordinary_order_money(stand: &Stand, offer: &Offer, [_, market]: &[Value; 2]) -> u128 {
    let value = |key: &str| u128::from(market[key].as_u64().unwrap());
    let reserve = u128::from(dearest(&offer.rates));
    let commission = reserve
        .checked_mul(value("commission_bp"))
        .unwrap()
        .div_ceil(10_000);
    let payout = stand.fee("payout");
    // S3: what the deal itself pays for the `market.closed` of an invoice.
    let report = Fees::market().report(&offer.rates, 1, false);
    let request = reserve + commission + if reserve == 0 { 0 } else { payout } + report;
    tee_market_api::economics::deal_network_fee_for_rates(&offer.rates) + request
}

async fn on_chain<F, T>(stand: &Stand, case: &str, label: &str, fact: F) -> T
where
    F: Fn(&[Event]) -> Option<T>,
{
    watch(case, label, async move {
        loop {
            stand.read().await;
            if let Some(found) = fact(&stand.seen.lock().unwrap()) {
                return found;
            }
        }
    })
    .await
}

enum B4 {
    Deployed(Vec<u8>),
    Refused(Value),
}

async fn b4(stand: &Stand, case: &str, wallet: [u8; 64], order: &Order) -> B4 {
    let to = hex::encode(order.book);
    on_chain(stand, case, "B4 outcome for original W1", |events| {
        events.iter().find_map(|e| {
            if e.source == order.book && e.name == "tee.stream.deployed" {
                let terms = ordinary_terms(order.book, &e.data)?;
                if terms[128..192] == wallet && terms[192..256] == order.fields[100..164] {
                    return Some(B4::Deployed(terms));
                }
            }
            if order.nonce.is_some()
                && e.source == wallet
                && e.name == "tee.call.failed"
                && e.data["to"] == to
                && e.data["nonce"].as_u64() == order.nonce
            {
                return Some(B4::Refused(e.data.clone()));
            }
            None
        })
    })
    .await
}

pub(super) async fn join_full_first(
    stand: &Stand,
    chain: &Link,
    gate: &OrderGate,
    deal: &Open,
    role: &str,
    sign: [u8; 32],
    original: ReceivedReceipt,
) {
    let case = "MK-10 first application call";
    let orders = gate.orders.lock().unwrap().clone();
    assert_eq!(
        orders.len(),
        1,
        "{case} INCONCLUSIVE: {role} original W1 attempts"
    );
    let order = &orders[0];
    let B4::Deployed(terms) = b4(stand, case, stand.wallet(role).0, order).await else {
        panic!("{case} FAIL_PRODUCT: {role} used a refused original order");
    };
    assert_eq!(
        terms, deal.terms,
        "{case} FAIL_PRODUCT: {role} B5 session terms"
    );
    let stream = deal.deal.stream;
    let handover = stand.event(stream, "tee.stream.handover", |_| true).await;
    assert_eq!(
        deal.deal.endpoint(&handover.data).as_ref(),
        Ok(&*deal.at.lock().unwrap()),
        "{case} FAIL_PRODUCT: {role} used a different handover"
    );
    let terminal = stand
        .event(stand.book(), "tee.request.closed", |data| {
            data["stream"] == hex::encode(stream) && data["n"] == 1
        })
        .await;
    let original_certificate = original.certificate(sign, case).await;
    let trace = chain.observations.observed.lock().unwrap();
    let sent = trace
        .invoices
        .get(&(stream, 1))
        .unwrap_or_else(|| panic!("{case} INCONCLUSIVE: {role} first certificate send absent"));
    let cert = request_certificate(&original_certificate, sign);
    assert_invoice_receipt(&sent[0], stream, 1, sign, &original_certificate);
    let context = Sha256::new()
        .chain_update(b"tee-market/v1/context\0")
        .chain_update(stream)
        .chain_update(1_u64.to_be_bytes())
        .finalize();
    assert_eq!(
        cert.context[..],
        context[..],
        "{case} FAIL_PRODUCT: {role} original context"
    );
    assert_eq!(cert.model_hash[..], Sha256::digest(MODEL)[..]);
    assert_eq!(
        (cert.status, cert.code, cert.input, cert.output, cert.cached),
        (1, 200, 812, 500, 0)
    );
    println!(
        "{case} {role} original W1 nonce={:?}, Stream={}, handover={}, receipt={}",
        order.nonce,
        hex::encode(stream),
        hex::encode(&handover.id),
        hex::encode(&terminal.id)
    );
}

// B5/S1 and G12: the persisted ordinary Init opens the compact event's
// endpoint digest and original backing. Use the specified byte order.
async fn stream_init(stand: &Stand, case: &str, terms: &[u8], offer: &Offer) {
    let stream: [u8; 64] = terms[..64].try_into().unwrap();
    let initialized = on_chain(stand, case, "native Stream Init", |events| {
        events
            .iter()
            .find(|e| e.source == stream && e.name == "avm.account.init")
            .cloned()
    })
    .await;
    let address = format!(
        "{}:{}",
        hex::encode(&terms[..32]),
        hex::encode(&terms[32..64])
    );
    let account = stand.command("inspect", &["--account", &address]).await;
    assert_eq!(
        account["selected_code_id"], stand.record["priority_stream_code"],
        "{case} FAIL_PRODUCT: original Stream Init selected different code"
    );
    let raw = hex::decode(account["raw_state"].as_str().unwrap()).unwrap();
    let mut expected = vec![2]; // S1 Stream role
    expected.extend(Sha256::digest(MODEL));
    expected.extend_from_slice(&terms[128..256]); // Wallet and the two buyer keys.
    expected.extend_from_slice(&terms[64..128]); // Seller wallet.
    expected.extend_from_slice(&terms[256..320]); // Miner key and TLS hash.
    expected.extend(offer.rates.to_bytes());
    expected.push(u8::try_from(offer.provider.len()).unwrap());
    expected.extend(offer.provider.as_bytes());
    let commission_bp = u64::from_be_bytes(terms[320..328].try_into().unwrap());
    expected.extend(u32::try_from(commission_bp).unwrap().to_le_bytes());
    let deal_money = u128::from_be_bytes(terms[336..352].try_into().unwrap());
    expected.extend(deal_money.to_le_bytes());
    expected.extend(stand.slot_backing().await.to_le_bytes());
    assert!(
        raw.starts_with(&expected),
        "{case} FAIL_PRODUCT: native Stream Init terms differ, id={}",
        hex::encode(&initialized.id)
    );
    println!(
        "{case} native original Stream Init id={} state_prefix_sha256={}",
        hex::encode(&initialized.id),
        hex::encode(Sha256::digest(&expected))
    );
}

async fn ready(stand: &Stand, case: &str, terms: &[u8], offer: &Offer) -> [u8; 64] {
    let stream: [u8; 64] = terms[..64].try_into().unwrap();
    assert_eq!(
        terms[64..128],
        offer.seller_wallet,
        "{case} FAIL_PRODUCT: B5 seller"
    );
    assert_eq!(
        terms[256..288],
        offer.miner_pubkey,
        "{case} FAIL_PRODUCT: B5 miner"
    );
    assert_eq!(
        terms[288..320],
        offer.tls_spki_sha256,
        "{case} FAIL_PRODUCT: B5 TLS pin"
    );
    assert_eq!(terms[353..], Sha256::digest(offer.provider.as_bytes())[..]);
    stream_init(stand, case, terms, offer).await;
    let handover = on_chain(stand, case, "S9 handover", |events| {
        events
            .iter()
            .rev()
            .find(|e| e.source == stream && e.name == "tee.stream.handover")
            .cloned()
    })
    .await;
    let enc = hex::decode(handover.data["enc"].as_str().unwrap()).unwrap();
    let ciphertext = hex::decode(handover.data["ciphertext"].as_str().unwrap()).unwrap();
    let sig =
        Signature::from_slice(&hex::decode(handover.data["miner_sig"].as_str().unwrap()).unwrap())
            .unwrap();
    let digest = Sha256::new()
        .chain_update(b"tee-market/v1/handover\0")
        .chain_update(stream)
        .chain_update(enc)
        .chain_update(ciphertext)
        .finalize();
    VerifyingKey::from_bytes(&offer.miner_pubkey)
        .unwrap()
        .verify_strict(&digest, &sig)
        .unwrap_or_else(|e| panic!("{case} FAIL_PRODUCT: S9 signature: {e}"));
    println!("{case} B5 Init={} S9={}", hex::encode(terms), handover.data);
    let rates = json!(hex::encode(offer.rates.to_bytes()));
    let of = json!(hex::encode(stream));
    let same = |data: &Value| data["stream"] == of && data["rates"] == rates && data["parts"] == 1;
    stand.event(stand.book(), "tee.stream.rates", same).await;
    stream
}

enum Submission {
    Order(Order),
    Returned(Result<Reply, tokio::task::JoinError>),
    Unobserved,
}

async fn submitted(gate: &OrderGate, task: &mut JoinHandle<Reply>) -> Submission {
    tokio::select! {
        arrived = tokio::time::timeout(WATCHDOG, gate.arrived.notified()) => {
            match arrived {
                Ok(()) => Submission::Order(gate.orders.lock().unwrap()[0].clone()),
                Err(_) => Submission::Unobserved,
            }
        }
        result = task => Submission::Returned(result),
    }
}

async fn report_first(case: &str, label: &str, submission: Submission, task: JoinHandle<Reply>) {
    let reply = match submission {
        Submission::Returned(reply) => reply,
        Submission::Order(order) => {
            println!("{case} {label} original W1 nonce={:?}", order.nonce);
            watch(case, "original order continuation", task).await
        }
        Submission::Unobserved => watch(case, "original call completion", task).await,
    };
    match reply {
        Ok(Reply::Stream(first, rest)) => {
            let terminal = rest.bytes().await;
            println!("{case} {label} original first reply and terminal: {first:?}, {terminal:?}");
        }
        other => println!("{case} {label} original first reply: {other:?}"),
    }
}

fn first(buyer: Arc<Buyer>, label: &'static str) -> JoinHandle<Reply> {
    tokio::spawn(async move {
        let mut body = call(label);
        body["script"] = json!(label);
        // Native order, handover, admission and first reply each have an
        // observation watchdog at their own boundary. Keep C4's clock and
        // avoid releasing this original application call on a whole-call timer.
        println!("original {label} application call entered");
        let reply = buyer.chat(body, None).await;
        println!("original {label} application call returned {reply:?}");
        println!(
            "original {label} buyer milestones: {:?}",
            buyer.marks.lock().unwrap()
        );
        reply
    })
}

async fn first_content(
    case: &str,
    label: &str,
    task: JoinHandle<Reply>,
    provider: &Provider,
    program: &Program,
    offer: &Offer,
) -> Result<FirstStream, String> {
    let reply = tokio::time::timeout(WATCHDOG, task)
        .await
        .map_err(|_| format!("{case} INCONCLUSIVE: watchdog before {label}'s first reply"))?
        .map_err(|err| {
            format!("{case} INCONCLUSIVE: {label}'s first call did not complete: {err}")
        })?;
    let Reply::Stream(initial, rest) = reply else {
        let dispatched = provider.signalled(label);
        return Err(format!("{case} INCONCLUSIVE: {label} original reply={reply:?}, provider first-content write={dispatched}, complete admission snapshot unavailable"));
    };
    // The provider reached its write before the HTTP client can see the
    // content. Its recorded signal may follow by one scheduling turn.
    if provider
        .observe(|| provider.signalled(label).then_some(()))
        .await
        .is_none()
    {
        return Err(format!(
            "{case} INCONCLUSIVE: {label} provider write not joined to first reply"
        ));
    }
    let peer = rest
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .unwrap_or_else(|| {
            panic!("{case} INCONCLUSIVE: no peer certificate on {label}'s first response")
        });
    let (_, leaf) = x509_parser::parse_x509_certificate(peer).unwrap();
    let spki: [u8; 32] = Sha256::digest(leaf.public_key().raw).into();
    assert_eq!(
        spki, offer.tls_spki_sha256,
        "{case} FAIL_PRODUCT: {label} C3 peer"
    );
    let address = program.config["address"].as_str().unwrap();
    let endpoint = format!("https://{address}/v1/chat/completions");
    assert_eq!(
        rest.url().as_str(),
        endpoint,
        "{case} FAIL_PRODUCT: {label} actual response endpoint"
    );
    let text = std::str::from_utf8(&initial).unwrap();
    let expected = json!({"choices":[{"index":0,"delta":{"content":label}}]});
    let has_content = text
        .lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .any(|data| serde_json::from_str::<Value>(data).is_ok_and(|value| value == expected));
    assert!(
        has_content && provider.signalled(label),
        "{case} FAIL_PRODUCT: {label} first response bytes={text:?}, provider write={}",
        provider.signalled(label)
    );
    println!(
        "{case} {label} C3 peer={} endpoint={endpoint} first content={text:?}",
        hex::encode(spki)
    );
    let receipt = ReceivedReceipt::from_response(&program.side.miner, &rest, case);
    Ok((initial, rest, receipt))
}

// G4, P12. The receipt supplies the original, never the wallet. Verify the
// signature over the entire W1 list, then compare the exact requested row.
fn assert_invoice_receipt(body: &Value, stream: [u8; 64], n: u64, key: [u8; 32], receipt: &Value) {
    use tee_market_api::{invoice_digest, Address, InvoiceList, InvoiceRow, Tmu5};
    let raw = hex::decode(body["list"].as_str().unwrap()).unwrap();
    let list = InvoiceList::from_bytes(&raw).unwrap();
    let digest = invoice_digest(&Address(stream), &Sha256::digest(MODEL).into(), &list);
    let sig = Signature::from_slice(&hex::decode(body["sig"].as_str().unwrap()).unwrap()).unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify_strict(&digest, &sig)
        .unwrap();
    let preimage = hex::decode(receipt["preimage"].as_str().unwrap()).unwrap();
    let original = Tmu5::parse(&preimage).unwrap();
    assert!(list.valid_numbers());
    assert!(list.rows.contains(&InvoiceRow::from_tmu5(n, &original)));
}

async fn settled(
    stand: &Stand,
    program: &Program,
    case: &str,
    id: [u8; 64],
    label: &str,
    offer: &Offer,
    (mut initial, rest, original): FirstStream,
) {
    initial.extend_from_slice(
        &rest.bytes().await.unwrap_or_else(|e| {
            panic!("{case} INCONCLUSIVE: {label} response transport ended: {e}")
        }),
    );
    let expected = router::wire(&[
        router::content(label),
        router::usage(API_MODEL, 812, 500, Some(0)),
        router::done(),
    ]);
    assert_eq!(
        initial, expected,
        "{case} FAIL_PRODUCT: {label} response differs from the scripted transcript"
    );
    assert!(buyer::terminal_error(&initial).is_none());
    let data = on_chain(
        stand,
        case,
        "original certificate settlement on Book",
        |events| {
            events
                .iter()
                .find(|e| {
                    e.source == stand.book()
                        && e.name == "tee.request.closed"
                        && e.data["stream"] == hex::encode(id)
                        && e.data["n"] == 1
                })
                .map(|e| e.data.clone())
        },
    )
    .await;
    let price = |kind: usize| u128::from(offer.rates.lines[kind].price);
    let paid = (812 * price(0) + 500 * price(4)) / 1_000_000;
    let original_certificate = original.certificate(offer.miner_pubkey, case).await;
    {
        let trace = program.chain.observations.observed.lock().unwrap();
        assert!(
            !trace.request_reads.iter().any(|(stream, _)| *stream == id),
            "{case} FAIL_PRODUCT: request-caused reads for an already observed handover: {:?}",
            trace.request_reads
        );
        let sent = trace.invoices.get(&(id, 1)).unwrap_or_else(|| {
            panic!(
            "{case} INCONCLUSIVE: native closure has no observed original invoice boundary: {data}"
        )
        });
        let cert = request_certificate(&original_certificate, offer.miner_pubkey);
        assert_invoice_receipt(&sent[0], id, 1, offer.miner_pubkey, &original_certificate);
        let context = Sha256::new()
            .chain_update(b"tee-market/v1/context\0")
            .chain_update(id)
            .chain_update(1_u64.to_be_bytes())
            .finalize();
        assert_eq!(
            cert.context[..],
            context[..],
            "{case} FAIL_PRODUCT: {label} G1 context"
        );
        assert_eq!(
            cert.model_hash[..],
            Sha256::digest(MODEL)[..],
            "{case} FAIL_PRODUCT: {label} certified model"
        );
        assert_eq!(
            (cert.status, cert.code, cert.input, cert.output, cert.cached),
            (1, 200, 812, 500, 0),
            "{case} FAIL_PRODUCT: {label} original certificate"
        );
        println!(
            "{case} {label} original cert={:?}, native result={data}",
            sent[0]
        );
    }
    assert_eq!(
        (data["status"].as_u64(), data["code"].as_u64()),
        (Some(1), Some(200)),
        "{case} FAIL_PRODUCT: {label} status/code in {data}"
    );
    assert_eq!(
        (
            data["input"].as_u64(),
            data["output"].as_u64(),
            data["cached"].as_u64()
        ),
        (Some(812), Some(500), Some(0)),
        "{case} FAIL_PRODUCT: {label} token accounting in {data}"
    );
    assert_eq!(
        data["amount"],
        paid.to_string(),
        "{case} FAIL_PRODUCT: {label} amount in {data}"
    );
    stand
        .received(
            offer.seller_wallet,
            id,
            &[stand.handover_return(stand.slot_backing().await), paid],
        )
        .await;
}

pub(super) async fn run(stand: Arc<Stand>, mode: &str) {
    let case = case_id(mode);
    let order = if mode == "b-held" { [B, A] } else { [A, B] };
    let last_slot = mode == "last-slot";
    let transport_failure = mode == "pre-token-failure";
    println!("{case} priority schedule {mode}");
    let provider = Arc::new(Provider::default());
    for (label, release) in [(A, "finish A"), (B, "finish B")] {
        let script = if label == B && transport_failure {
            vec![Step::Signal("B transport opened"), Step::Abort]
        } else {
            vec![
                Step::Head(200, "text/event-stream"),
                router::content(label),
                Step::Signal(label),
                Step::Wait(release),
                router::usage(API_MODEL, 812, 500, Some(0)),
                router::done(),
            ]
        };
        provider.script(label, script);
    }
    let blocks = stand.clone();
    tokio::spawn(async move { blocks.blocks().await });
    stand.read().await;
    let world = Arc::new(SandboxWorld::new(&stand).await);
    *stand.sandbox.lock().unwrap() = Some(world.clone());
    world.configure_directly(&stand, world.config(true)).await;
    let side = MinerSide::scripted(provider.clone()).await;
    // The scenario demands one slot per eligible buyer. The last-slot
    // variation deliberately admits only one of the two orders.
    let minimum = if last_slot { 1 } else { 2 };
    let settings = Some(json!({MODEL:{(profile_of(MODEL)): {
        "prices":stand.record["prices"], "deals":minimum, "context_length":4096
    }}}));
    let mut program = Program::begin(&stand, "developer", side, &[MODEL], settings).await;
    let book = stand.book();
    let seller = stand.wallet("developer").0;
    let sign = program.side.sign();
    let eligibility = on_chain(
        &stand,
        case,
        "independently opened live allotment",
        |events| {
            let sells = program.chain.sells.lock().unwrap();
            allotment(events, &sells, book, seller, sign, stand.now()).transpose()
        },
    )
    .await;
    let (offer, remaining) =
        eligibility.unwrap_or_else(|error| panic!("{case} INCONCLUSIVE: {error}"));
    assert!(
        remaining >= minimum && (!last_slot || remaining == 1),
        "{case} FAIL_TEST: expected {minimum} usable slots, replayed {remaining}"
    );
    println!(
        "{case} C1 native candidate: wallet={}, provider={}, rates={:?}, slots={}",
        hex::encode(offer.seller_wallet),
        offer.provider,
        offer.rates,
        remaining
    );
    let registration = stand
        .event(seller, "tee.registration_v2", |data| {
            data["miner_pubkey"] == hex::encode(sign)
        })
        .await;
    assert_eq!(
        registration.data["tls_spki_sha256"],
        hex::encode(offer.tls_spki_sha256),
        "{case} FAIL_TEST: signed offer and native registration use different peers"
    );
    assert!(
        registration.data["expires_at"]
            .as_u64()
            .is_some_and(|expires| expires >= offer.expires_at)
            && registration.block_time <= offer.signed_at,
        "{case} FAIL_TEST: missing current registration for the independently opened offer"
    );
    let history = stand
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.source == book && e.name == "tee.request.closed")
        .map(|e| e.data.clone())
        .collect::<Vec<_>>();
    println!(
        "{case} C1 prior native history={history:?}; registration={}",
        registration.data
    );
    // C1 singleton: `allotment` above refuses any stored Book offer of another
    // (wallet, provider), so the replayed candidate set is exactly this pair.

    let role = |label| if label == A { BUYER } else { CUSTOMER_B };
    let [held_label, free_label] = order;
    let held = OrderGate::new(last_slot);
    let free = OrderGate::new(last_slot);
    let (held_buyer, _) = stand
        .buyer_with_order_gate(role(held_label), "priority-held", Some(held.clone()))
        .await;
    let (free_buyer, _) = stand
        .buyer_with_order_gate(role(free_label), "priority-free", Some(free.clone()))
        .await;
    let a_buyer = if held_label == A {
        &held_buyer
    } else {
        &free_buyer
    };
    a_buyer.deploy().await;
    let packages = stand.packages();
    let gosh = account(stand.gosh())[..32].try_into().unwrap();
    for role in [BUYER, CUSTOMER_B] {
        let (address, _) = stand.wallet(role);
        let id = stand.wallet_id(role).await;
        assert_eq!(
            address,
            k1::wallet(&packages, &gosh, &id),
            "{case} FAIL_TEST: {role} K1 identity"
        );
        let account = stand
            .command(
                "inspect",
                &["--account", stand.record["wallets"][role].as_str().unwrap()],
            )
            .await;
        assert_eq!(
            account["selected_code_id"], stand.record["wallet_code"],
            "{case} FAIL_TEST: {role} wallet must have its initialized K1 code"
        );
        assert!(
            account["balances"]["2"]
                .as_str()
                .and_then(|b| b.parse::<u128>().ok())
                .is_some_and(|b| b > 0),
            "{case} FAIL_TEST: {role} wallet is unfunded"
        );
    }
    assert_ne!(
        stand.wallet(BUYER).1,
        stand.wallet(CUSTOMER_B).1,
        "{case} FAIL_TEST: fixture buyer keys"
    );
    for buyer in [&held_buyer, &free_buyer] {
        seen(buyer, "observed native Book offer", |view| {
            view.newest(book, "tee.offer.stored", |data| {
                data["miner_pubkey"] == hex::encode(offer.miner_pubkey)
                    && data["signed_at"] == offer.signed_at
            })
            .map(|_| ())
        })
        .await;
    }
    program.side.read_status().await;
    let capacity = &program.side.status;
    let qualified = &capacity["profiles"][profile_of(MODEL)];
    println!("{case} P8 before calls: guest_slots={} provider_slots={} probe={} applied_capacity={} hosted_daughters={}",
        capacity["slots"], qualified["slots"], qualified["probe"][MODEL], capacity["sale_capacity"],
        world.vpsbg().count());
    assert!(
        qualified["slots"]["max"]
            .as_u64()
            .is_some_and(|max| max >= u64::from(minimum)),
        "{case} FAIL_TEST: selected case requires {minimum} qualified pair slots"
    );
    // Test specification 7.1a: shared P8 capacity with the concurrent Sandbox load is not
    // independently established here; the verdict keeps that premise open.
    println!("{case} premise OPEN: shared P8 capacity including concurrent Sandbox load");
    let rentals = Arc::new(RentalGate {
        round: 0.into(),
        milestones: Default::default(),
        changed: Notify::new(),
        release: Semaphore::new(0),
        output: Notify::new(),
    });
    let hosting = world.vpsbg();
    let renting = tokio::spawn(sandbox_rentals(
        stand.clone(),
        world,
        Some(rentals.clone()),
        None,
    ));
    // Delivery and both first inference orders are concurrent. The
    // workload stays gated at Delivery until the actual first contents.
    let mut held_call = first(held_buyer.clone(), held_label);
    let mut free_call;
    let held_submission;
    if last_slot {
        free_call = first(free_buyer.clone(), free_label);
        watch(
            case,
            "both clients selected before their original orders were submitted",
            async {
                tokio::join!(held.selected.notified(), free.selected.notified());
            },
        )
        .await;
        held.submit.add_permits(1);
        held_submission = submitted(&held, &mut held_call).await;
        free.submit.add_permits(1);
    } else {
        held_submission = submitted(&held, &mut held_call).await;
        free_call = first(free_buyer.clone(), free_label);
    }
    let free_submission = submitted(&free, &mut free_call).await;
    let (held_order, free_order) = match (held_submission, free_submission) {
        (Submission::Order(held), Submission::Order(free)) => (held, free),
        (held_result, free_result) => {
            let label = if matches!(held_result, Submission::Order(_)) {
                free_label
            } else {
                held_label
            };
            held.open();
            free.open();
            rentals.release.add_permits(1);
            provider.release("finish A");
            provider.release("finish B");
            tokio::join!(
                report_first(case, held_label, held_result, held_call),
                report_first(case, free_label, free_result, free_call),
            );
            panic!(
                "{case} INCONCLUSIVE: {label}'s first application call has no joined W1 submission"
            );
        }
    };
    let values = stand.values().await;
    let deal_money = ordinary_order_money(&stand, &offer, &values);
    for order in [&held_order, &free_order] {
        assert_eq!(
            order.value,
            deal_money + BOOK_TARIFF,
            "{case} FAIL_PRODUCT: W1 attachment for original B4"
        );
    }
    observe_order(case, &held_order, book, &offer);
    observe_order(case, &free_order, book, &offer);
    assert_ne!(
        &held_order.fields[100..132],
        &free_order.fields[100..132],
        "{case} FAIL_PRODUCT: reused buyer signing key"
    );
    assert_ne!(
        &held_order.fields[132..164],
        &free_order.fields[132..164],
        "{case} FAIL_PRODUCT: reused buyer box key"
    );
    let held_outcome = b4(&stand, case, stand.wallet(role(held_label)).0, &held_order).await;
    let free_outcome = b4(&stand, case, stand.wallet(role(free_label)).0, &free_order).await;
    let B4::Deployed(held_terms) = held_outcome else {
        let B4::Refused(refused) = held_outcome else {
            unreachable!()
        };
        held.open();
        free.open();
        rentals.release.add_permits(1);
        provider.release("finish A");
        provider.release("finish B");
        tokio::join!(
            report_first(case, held_label, Submission::Order(held_order), held_call),
            report_first(case, free_label, Submission::Order(free_order), free_call),
        );
        panic!("{case} INCONCLUSIVE: held buyer's first B4 was refused: {refused}");
    };
    let held_stream = ready(&stand, case, &held_terms, &offer).await;

    if last_slot {
        let refused = match free_outcome {
            B4::Refused(refused) => refused,
            B4::Deployed(second) => {
                stand.read().await;
                let events = stand.seen.lock().unwrap().clone();
                let Some(at) = events.iter().position(|event| {
                    event.source == book
                        && event.name == "tee.stream.deployed"
                        && ordinary_terms(book, &event.data).as_ref() == Some(&second)
                }) else {
                    panic!("{case} INCONCLUSIVE: second B4 event absent from joined trace");
                };
                let transaction = &events[at].id[..32];
                let beginning = events[..=at]
                    .iter()
                    .position(|event| event.id.starts_with(transaction))
                    .unwrap();
                let before = allotment(
                    &events[..beginning],
                    &program.chain.sells.lock().unwrap(),
                    book,
                    seller,
                    sign,
                    events[at].block_time,
                );
                held.open();
                free.open();
                rentals.release.add_permits(1);
                provider.release("finish A");
                provider.release("finish B");
                tokio::join!(
                    report_first(case, held_label, Submission::Order(held_order), held_call),
                    report_first(case, free_label, Submission::Order(free_order), free_call),
                );
                match before {
                    Ok(None) => panic!("{case} FAIL_PRODUCT: second deployment without another funded allotment"),
                    Ok(Some((refilled, slots))) => panic!("{case} INCONCLUSIVE: later sell allowed a second original deployment: version={}, remaining={slots}", refilled.signed_at),
                    Err(error) => panic!("{case} INCONCLUSIVE: second deployment eligibility: {error}"),
                }
            }
        };
        free.open();
        let reply = watch(case, "B first call after native refusal", free_call)
            .await
            .unwrap();
        stand.read().await;
        let remaining = allotment(
            &stand.seen.lock().unwrap(),
            &program.chain.sells.lock().unwrap(),
            book,
            seller,
            sign,
            stand.now(),
        )
        .unwrap_or_else(|e| {
            panic!("{case} INCONCLUSIVE: B's first reply={reply:?}, alternatives={e}")
        });
        println!(
            "{case} C2 excludes original pair; same-pair inventory at continuation: {:?}",
            remaining
                .as_ref()
                .map(|(offer, left)| (offer.signed_at, left))
        );
        assert!(matches!(reply, Reply::Nothing),
            "{case} FAIL_PRODUCT: original native refusal={refused}, no eligible alternative, B reply={reply:?}");
        assert_eq!(
            refused["status"], 1301,
            "{case} FAIL_PRODUCT: unrelated refusal: {refused}"
        );
        admission_view(
            &stand,
            &program.chain,
            &program.clock,
            case,
            held_stream,
            &held_terms,
            &offer.rates,
        )
        .await;
        held.open();
        let a = first_content(case, A, held_call, &provider, &program, &offer)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        rentals.release.add_permits(1);
        provider.release("finish A");
        settled(&stand, &program, case, held_stream, A, &offer, a).await;
    } else {
        let B4::Deployed(free_terms) = free_outcome else {
            let B4::Refused(refused) = free_outcome else {
                unreachable!()
            };
            held.open();
            free.open();
            rentals.release.add_permits(1);
            provider.release("finish A");
            provider.release("finish B");
            tokio::join!(
                report_first(case, held_label, Submission::Order(held_order), held_call),
                report_first(case, free_label, Submission::Order(free_order), free_call),
            );
            panic!("{case} INCONCLUSIVE: free buyer's first B4 was refused: {refused}");
        };
        let free_stream = ready(&stand, case, &free_terms, &offer).await;
        assert_ne!(
            held_stream, free_stream,
            "{case} FAIL_PRODUCT: buyers share a stream"
        );
        if transport_failure {
            // Both first orders raced; only B encounters the deliberate
            // provider loss. Complete A before invalidating the shared pair.
            admission_view(
                &stand,
                &program.chain,
                &program.clock,
                case,
                held_stream,
                &held_terms,
                &offer.rates,
            )
            .await;
            held.open();
            let a = first_content(case, A, held_call, &provider, &program, &offer)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            rentals.release.add_permits(1);
            provider.release("finish A");
            settled(&stand, &program, case, held_stream, A, &offer, a).await;
            admission_view(
                &stand,
                &program.chain,
                &program.clock,
                case,
                free_stream,
                &free_terms,
                &offer.rates,
            )
            .await;
            free.open();
            let reply = watch(
                case,
                "B first call after controlled pre-token loss",
                free_call,
            )
            .await
            .unwrap();
            assert!(
                provider.signalled("B transport opened"),
                "{case} INCONCLUSIVE: B's first reply preceded an observed fault: {reply:?}"
            );
            let aborted = provider.observe(|| provider.outcome(B)).await;
            assert_eq!(
                aborted,
                Some(false),
                "{case} INCONCLUSIVE: B's aborted provider transport was not observed"
            );
            stand.read().await;
            let remaining = allotment(
                &stand.seen.lock().unwrap(),
                &program.chain.sells.lock().unwrap(),
                book,
                seller,
                sign,
                stand.now(),
            )
            .unwrap_or_else(|e| {
                panic!("{case} INCONCLUSIVE: original B reply={reply:?}, C4 alternatives={e}")
            });
            println!(
                "{case} C4 excludes original pair; same-pair inventory at continuation: {:?}",
                remaining
                    .as_ref()
                    .map(|(offer, left)| (offer.signed_at, left))
            );
            let Reply::Json(502, value) = reply else {
                panic!(
                    "{case} FAIL_PRODUCT: pre-token provider abort but original reply={reply:?}"
                );
            };
            println!("{case} B original pre-token failure: {value}");
            let original = request_certificate(&value["error"]["metadata"]["certificate"], sign);
            let context = Sha256::new()
                .chain_update(b"tee-market/v1/context\0")
                .chain_update(free_stream)
                .chain_update(1_u64.to_be_bytes())
                .finalize();
            assert_eq!(
                original.context[..],
                context[..],
                "{case} FAIL_PRODUCT: original B certificate context"
            );
            assert_eq!(
                (
                    original.status,
                    original.code,
                    original.input,
                    original.output,
                    original.cached
                ),
                (4, 502, 0, 0, 0),
                "{case} FAIL_PRODUCT: original B certificate fields"
            );
            let closed = on_chain(&stand, case, "B original zero-payment refusal", |events| {
                events
                    .iter()
                    .find(|e| {
                        e.source == book
                            && e.name == "tee.request.closed"
                            && e.data["stream"] == hex::encode(free_stream)
                            && e.data["n"] == 1
                    })
                    .map(|e| e.data.clone())
            })
            .await;
            assert_eq!(closed["status"], 4, "{case} FAIL_PRODUCT: {closed}");
            assert_eq!(closed["code"], 502, "{case} FAIL_PRODUCT: {closed}");
            assert_eq!(closed["amount"], "0", "{case} FAIL_PRODUCT: {closed}");
        } else {
            // Let the Sandbox native polling complete on the running clock
            // before holding the clock at first content.
            let sandbox = rentals.wait_through(case, 0, 4).await;
            if let Err(stage) = sandbox {
                println!("{case} INCONCLUSIVE: no witness for Sandbox {stage}; finish both original buyer calls");
            } else {
                // The held rental's daughter is hosted across this §9.1 read.
                let before = hosting.count();
                program.side.read_status().await;
                let hosted = (before, hosting.count());
                let capacity = &program.side.status;
                let qualified = &capacity["profiles"][profile_of(MODEL)];
                println!("{case} P8 with the Sandbox rental: guest_slots={} provider_slots={} probe={} applied_capacity={} hosted_daughters={hosted:?}",
                    capacity["slots"], qualified["slots"], qualified["probe"][MODEL], capacity["sale_capacity"]);
                assert_eq!(
                    hosted,
                    (1, 1),
                    "{case} INCONCLUSIVE: the Sandbox rental is not hosted at the §9.1 read"
                );
            }
            admission_view(
                &stand,
                &program.chain,
                &program.clock,
                case,
                free_stream,
                &free_terms,
                &offer.rates,
            )
            .await;
            admission_view(
                &stand,
                &program.chain,
                &program.clock,
                case,
                held_stream,
                &held_terms,
                &offer.rates,
            )
            .await;
            let (held_answer, free_answer, overlap) = controlled_time(case, async {
            free.open();
            let free_answer =
                first_content(case, free_label, free_call, &provider, &program, &offer).await;
                admission_view(&stand, &program.chain, &program.clock, case, held_stream, &held_terms, &offer.rates).await;
                held.open();
            let held_answer =
                first_content(case, held_label, held_call, &provider, &program, &offer).await;
            let (held_answer, free_answer) = match (held_answer, free_answer) {
                (Ok(held_answer), Ok(free_answer)) => (held_answer, free_answer),
                (held, free) => {
                    provider.release("finish A");
                    provider.release("finish B");
                    // Retain both original results, including the answer
                    // after the first divergence. Neither is replayed.
                    let mut failures = Vec::new();
                    for (label, result) in [(free_label, free), (held_label, held)] {
                        match result {
                            Ok((start, rest, _)) => {
                                let terminal = rest.bytes().await;
                                println!("{case} {label} original first reply and terminal: {start:?}, {terminal:?}");
                            }
                            Err(failure) => failures.push(failure),
                        }
                    }
                    panic!("{}", failures.join("\n"));
                }
            };
            // The first rental has not started the workload until now, so
            // earlier output cannot leave a permit for this observation.
            assert!(provider.outcome(free_label).is_none());
            assert!(provider.outcome(held_label).is_none());
            rentals.release.add_permits(1);
            let overlap = if sandbox.is_ok() {
                tokio::time::timeout(WATCHDOG, rentals.output.notified()).await.is_ok()
            } else {
                false
            };
            assert!(
                provider.outcome(free_label).is_none(),
                "{case} FAIL_TEST: {free_label} stream already ended before overlap"
            );
            assert!(
                provider.outcome(held_label).is_none(),
                "{case} FAIL_TEST: {held_label} stream ended before workload overlap"
            );
            provider.release("finish A");
            provider.release("finish B");
                (held_answer, free_answer, overlap)
            }).await;
            tokio::join!(
                settled(
                    &stand,
                    &program,
                    case,
                    held_stream,
                    held_label,
                    &offer,
                    held_answer
                ),
                settled(
                    &stand,
                    &program,
                    case,
                    free_stream,
                    free_label,
                    &offer,
                    free_answer
                )
            );
            if !overlap {
                panic!("{case} INCONCLUSIVE: both original calls settled but Sandbox overlap was unwitnessed");
            }
        }
    }
    for round in 0..2 {
        if let Err(stage) = rentals.wait_through(case, round, 7).await {
            panic!(
                "{case} INCONCLUSIVE: no witness for Sandbox round {} {stage}",
                round + 1
            );
        }
    }
    watch(case, "both Sandbox rental workers finished", renting)
        .await
        .unwrap();
    program.task.abort();
    println!("{case} reached end of scoped scenario");
}

pub(super) fn case_id(mode: &str) -> &'static str {
    match mode {
        "a-held" => "MK-10.R01",
        "b-held" => "MK-10.R02",
        "last-slot" => "MK-10.R03",
        "pre-token-failure" => "MK-10.N01",
        _ => panic!("MK-10 FAIL_TEST: unknown priority scenario {mode}"),
    }
}
