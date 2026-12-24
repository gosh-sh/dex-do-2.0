//! The market from the seller to the buyer over its contracts on a local stand. `tests/e2e/market_run.py`
//! prepares the stand and runs this test with `MARKET_RUN`, the path of its `market.json`.
use super::buyer::{self, deleted, Buyer, Deal, Keys, Money, Offer, Open, Reply, View};
use super::seller_e2e::{fixture, listen, profile_of, MinerSide, SECOND};
use super::*;
use sandbox_hosting_double::{
    module::{self, ModuleRoute},
    vpsbg::{self, Vpsbg},
};
use sandbox_records::{
    sbc3, DaughterManifest, NetworkRelease, Profile, ProfileEntry, Record as _, SandboxConfigure,
};
use std::{collections::BTreeMap, path::PathBuf, sync::atomic::AtomicU64, time::Instant};
use tee_buyer::sdk::{Answer, Client, Setup};
use tee_seller::{
    daughter::{DaughterAppraiser, Trust},
    daughter_tls::Tls,
    k1, method_id,
    module_hosting::{AttestedModule, ModuleHosting, OrderingChain, Target},
    network::Account,
    sandbox::{Rent, StorageFunding},
    sandbox_run::{Inputs, Lifecycle, Submission},
    stand::{BookCode, StandChain, StandProofs, StandSandboxMarket},
    Chain, ChainUpdate, Event, Fees, GuestClock, Identities, Runtime, SandboxRun, Seller,
    WalletCall,
};
use tee_seller_client::sdk::{self as seller_sdk, SellOptions, SellerClient};

/// S8.4: the storage funding that the seller program's network inputs configure.
const STORAGE: StorageFunding = StorageFunding {
    attachment: 1_000_000_000,
    interval_s: 864_000,
};

mod mining;
mod priority;
mod sdk;

const MODEL: &str = "canonical";
/// The stand identity of the buyer, the owner of the buyer wallet.
const BUYER: &str = "package-owner";
/// The block interval of the stand, which `Stand::blocks` keeps; the Sandbox run and its customer
/// take it as the network's block production time.
const BLOCK: Duration = Duration::from_secs(30);
/// Existing Market lane per-observation watchdog (§7 of the test specification).
const MARKET_OBSERVATION: Duration = Duration::from_secs(240);
/// GOSH Sandbox §2: the stand identity of buyer B, the customer of the trade step's sandbox. The
/// stand signs each external deploy with its developer identity and `sandbox::verify` takes that
/// signer as the customer, so it is `developer`, the seller's own identity.
const CUSTOMER_B: &str = "developer";
/// The seed of the identity `developer` (`market_run.py`, `SEEDS`), the seller's key.
const SELLER_SEED: [u8; 32] = [0x31; 32];
/// The daughter release of the trade step (K3 `add_daughter`): the SHA-256 of its UKI.
fn daughter_release() -> [u8; 32] {
    sandbox_records::crypto::sha256(vpsbg::DAUGHTER_UKI)
}
/// The price per minute of buyer B's lease and the seller's minimum (GOSH Sandbox §2).
const SANDBOX_PRICE: u128 = 5;

/// `<dapp>:<account>` as the contracts' 64 bytes.
fn account(text: &str) -> [u8; 64] {
    let bytes = hex::decode(text.replace(':', "")).unwrap();
    bytes.try_into().unwrap()
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
/// G12: one ABI `bytes` value.
fn abi(value: &[u8]) -> Vec<u8> {
    [&(value.len() as u32).to_le_bytes(), value].concat()
}
fn bytes<const N: usize>(data: &Value, name: &str) -> [u8; N] {
    let bytes = hex::decode(data[name].as_str().unwrap()).unwrap();
    bytes.try_into().unwrap()
}

/// The calls of this test and of its seller programs' wallets that the stand ran: when each one
/// started and ended, and what it ran. The stand has no block interval: each call is one block, at
/// its own block time, of one external message and the internal messages that it causes.
type Ran = Arc<Mutex<Vec<(Instant, Instant, String)>>>;

/// The prepared stand.
struct Stand {
    record: Value,
    endpoint: String,
    client: reqwest::Client,
    /// Reads the events for the test; the seller program has its own reader.
    events: StandChain,
    seen: Mutex<Vec<Event>>,
    /// One call at a time: the stand refuses a call before the time of an earlier one. The
    /// sends of the seller programs' wallets take it too, since they run in the second of their
    /// nonce, which can be later than the time of a call made just before.
    calls: Arc<tokio::sync::Mutex<()>>,
    /// How far the chain is ahead of the wall clock.
    ahead: AtomicU64,
    ran: Ran,
    reclaim: Mutex<Option<Vec<u8>>>,
    book_trace: Option<Arc<Mutex<Vec<Value>>>>,
    /// GOSH Sandbox: once set, the seller program of `developer` also runs its Sandbox run.
    sandbox: Mutex<Option<Arc<SandboxWorld>>>,
}
impl Stand {
    fn open() -> Self {
        let path = std::env::var("MARKET_RUN").expect("MARKET_RUN");
        let record: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        Self::from_record(record)
    }
    fn from_record(record: Value) -> Self {
        let endpoint = record["endpoint"].as_str().unwrap().to_owned();
        let ahead = record["time"].as_u64().unwrap().saturating_sub(now());
        let stand = Self {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            events: StandChain::new(endpoint.clone(), [0; 64]).unwrap(),
            seen: Mutex::default(),
            calls: Default::default(),
            ahead: 0.into(),
            ran: Default::default(),
            reclaim: Mutex::default(),
            book_trace: record["priority_setup"]
                .as_str()
                .or(record["priority_scenario"].as_str())
                .map(|_| Arc::new(Mutex::new(Vec::new()))),
            sandbox: Mutex::default(),
            record,
            endpoint,
        };
        stand.move_clocks(ahead);
        stand
    }
    /// The chain's time goes on, and with it the guest clock of the miners (P13).
    fn move_clocks(&self, seconds: u64) {
        self.ahead.fetch_add(seconds, Ordering::SeqCst);
        CLOCK_AHEAD_MS.fetch_add(seconds * 1000, Ordering::SeqCst);
    }
    fn now(&self) -> u64 {
        now() + self.ahead.load(Ordering::SeqCst)
    }
    fn book(&self) -> [u8; 64] {
        self.book_of(MODEL)
    }
    fn book_of(&self, model: &str) -> [u8; 64] {
        account(self.record["books"][model].as_str().unwrap())
    }
    fn book_code(&self) -> BookCode {
        BookCode {
            gosh: account(self.gosh())[..32].try_into().unwrap(),
            packages: k1::PackageIds::WithCatalog(bytes(&self.record, "ids")),
            selected_code_id: bytes(&self.record, "book_code"),
        }
    }
    fn gosh(&self) -> &str {
        self.record["gosh"].as_str().unwrap()
    }
    fn shared(&self, name: &str) -> [u8; 64] {
        account(self.record["shared"][name].as_str().unwrap())
    }
    /// The wallet and the public key of the stand identity `role`.
    fn wallet(&self, role: &str) -> ([u8; 64], [u8; 32]) {
        let wallet = account(self.record["wallets"][role].as_str().unwrap());
        (
            wallet,
            decode32(self.record["keys"][role].as_str().unwrap()),
        )
    }
    fn fee(&self, name: &str) -> u128 {
        self.record["fees"][name].as_u64().unwrap().into()
    }
    /// G8, K2: the fees of the market's contracts.
    fn fees(&self) -> Fees {
        Fees {
            rent_per_day: self.fee("rent_per_day"),
            payout: self.fee("payout"),
            invoice_report: Fees::MARKET.invoice_report,
            work: self.fee("work"),
            deploy: self.fee("deploy"),
        }
    }
    /// G8: `rent_fee` of a deal with these market values.
    fn rent(&self, market: &Value) -> u128 {
        let [closing, idle] = ["closing_s", "stream_idle_s"].map(|name| market[name].as_u64());
        (self.fee("rent_per_day") * u128::from(closing.unwrap() + idle.unwrap())).div_ceil(86_400)
    }
    /// G8: `deal_network_fee` of a deal with these market values.
    fn deal_network(&self, market: &Value) -> u128 {
        self.fee("deploy") + self.kept(market)
    }
    /// S9: the seller's first handover returns its frozen backing.
    fn handover_return(&self, backing: u128) -> u128 {
        backing.saturating_sub(self.fee("payout"))
    }
    /// S1: what the stream contract keeps of it.
    fn kept(&self, market: &Value) -> u128 {
        self.rent(market) + self.fee("payout") + tee_market_api::STREAM_TERMINAL_ROUTES
    }
    async fn command(&self, name: &str, args: &[&str]) -> Value {
        let reply = self
            .client
            .post(format!("{}/command", self.endpoint))
            .json(&json!({"command":name,"args":args}))
            .send()
            .await
            .unwrap();
        let status = reply.status();
        let reply: Value = reply.json().await.unwrap();
        assert!(status.is_success(), "{name} {args:?}: {reply}");
        reply
    }
    /// An external call, which the stand identity `role` signs; `what` names it in `ran`.
    async fn call(&self, role: &str, to: &str, method: &str, body: &[u8], what: &str) -> Value {
        let _call = self.calls.lock().await;
        let start = Instant::now();
        let time = self.now();
        let reply = self
            .command(
                "call",
                &[
                    "--address",
                    to,
                    "--method",
                    method,
                    "--args-json",
                    &json!(format!("0x{}", hex::encode(body))).to_string(),
                    "--identity",
                    role,
                    "--block-time",
                    &time.to_string(),
                    "--created-at",
                    &time.to_string(),
                    "--expire-at",
                    &(time + 600).to_string(),
                    "--fuel-fee-shells",
                    "1000",
                ],
            )
            .await;
        let ran = (start, Instant::now(), format!("{role} {what}"));
        self.ran.lock().unwrap().push(ran);
        reply
    }
    /// W1: the owner `role` of a wallet sends one message through it.
    async fn send(
        &self,
        role: &str,
        to: &[u8; 64],
        method: &str,
        fields: &[u8],
        value: u128,
    ) -> Value {
        self.send_method(role, to, method_id(method), method, fields, value)
            .await
    }
    /// W1: one message of method id `id` (0 is a deploy) through the wallet of `role`.
    async fn send_method(
        &self,
        role: &str,
        to: &[u8; 64],
        id: u64,
        method: &str,
        fields: &[u8],
        value: u128,
    ) -> Value {
        let mut out = to.to_vec();
        out.extend(id.to_le_bytes());
        out.extend(u32::from(value > 0).to_le_bytes());
        if value > 0 {
            out.extend(2u32.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out.extend(100_000u128.to_le_bytes());
        out.extend(abi(&abi(fields)));
        let wallet = self.record["wallets"][role].as_str().unwrap();
        self.call(role, wallet, "wallet.send", &out, method).await
    }
    /// K1: the owner deploys the buyer wallet with its key into the owner's own DApp, once the
    /// owner has put the wallet's money on its address.
    async fn deploy_wallet(&self) {
        let _call = self.calls.lock().await;
        let (time, init) = (
            self.now(),
            format!("0x{}", self.record["ids"].as_str().unwrap()),
        );
        let [time, expire] = [time, time + 600].map(|time| time.to_string());
        self.command(
            "deploy",
            &[
                "--selected-code-id",
                self.record["wallet_code"].as_str().unwrap(),
                "--check-memory",
                "--salt-hex",
                self.record["keys"][BUYER].as_str().unwrap(),
                "--init-json",
                &json!(init).to_string(),
                "--owner-id",
                self.gosh().split(':').next().unwrap(),
                // K1: Wallet Init requires the native external signature of the salt's key.
                "--identity",
                BUYER,
                "--block-time",
                &time,
                "--created-at",
                &time,
                "--expire-at",
                &expire,
                "--fuel-fee-shells",
                "1000",
            ],
        )
        .await;
    }
    /// K1: the external committed-code deploy of `selected_code_id` with `owner` as owner_id, once
    /// its money is on the address. The stand signs every external deploy with its `developer`
    /// identity.
    async fn deploy_external(
        &self,
        selected_code_id: &[u8; 32],
        salt: &[u8],
        init: &[u8],
        owner: &[u8; 32],
    ) {
        let _call = self.calls.lock().await;
        let time = self.now();
        let [time, expire] = [time, time + 600].map(|time| time.to_string());
        self.command(
            "deploy",
            &[
                "--selected-code-id",
                &hex::encode(selected_code_id),
                "--check-memory",
                "--salt-hex",
                &hex::encode(salt),
                "--init-json",
                &json!(format!("0x{}", hex::encode(init))).to_string(),
                "--owner-id",
                &hex::encode(owner),
                "--block-time",
                &time,
                "--created-at",
                &time,
                "--expire-at",
                &expire,
                "--fuel-fee-shells",
                "1000",
            ],
        )
        .await;
    }
    /// The buyer client of the buyer wallet with its disk next to `market.json` (C9), which
    /// follows the chain in the background (C11).
    async fn buyer(self: &Arc<Self>) -> (Arc<Buyer>, JoinHandle<()>) {
        self.buyer_as(BUYER, "buyer").await
    }
    /// The buyer client of the stand identity `role`, with its state in the file `disk`.
    async fn buyer_as(self: &Arc<Self>, role: &str, disk: &str) -> (Arc<Buyer>, JoinHandle<()>) {
        self.buyer_with_order_gate(role, disk, None).await
    }

    async fn buyer_with_order_gate(
        self: &Arc<Self>,
        role: &str,
        disk: &str,
        gate: Option<Arc<priority::OrderGate>>,
    ) -> (Arc<Buyer>, JoinHandle<()>) {
        let (wallet, setup) = self.transport(role, disk, gate);
        let Setup {
            address,
            parameters,
            packages,
            gosh,
            fees,
            disk,
        } = setup;
        let buyer = Buyer::start(wallet, address, parameters, packages, gosh, fees, disk).await;
        (buyer.clone(), tokio::spawn(buyer.follow()))
    }
    /// The buyer SDK client of the stand identity `role`, as an application starts it, over the
    /// same native transport.
    async fn client_with_order_gate(
        self: &Arc<Self>,
        role: &str,
        disk: &str,
        gate: Option<Arc<priority::OrderGate>>,
    ) -> Client {
        let (wallet, setup) = self.transport(role, disk, gate);
        Client::start(wallet, setup).await
    }
    /// The buyer wallet of the stand identity `role` as the native transport of a buyer client,
    /// and the rest of its start, with its state in the file `disk`.
    fn transport(
        self: &Arc<Self>,
        role: &str,
        disk: &str,
        gate: Option<Arc<priority::OrderGate>>,
    ) -> (Arc<StandWallet>, Setup) {
        let (address, _) = self.wallet(role);
        let wallet = Arc::new(StandWallet::new(self.clone(), role, address, gate));
        let setup = Setup {
            address,
            parameters: self.shared("parameters"),
            packages: k1::PackageIds::WithCatalog(bytes(&self.record, "ids")),
            gosh: account(self.gosh())[..32].try_into().unwrap(),
            fees: self.fees(),
            disk: PathBuf::from(std::env::var("MARKET_RUN").unwrap()).with_file_name(disk),
        };
        (wallet, setup)
    }
    /// K1: the GOSH multisig calls a shared contract.
    async fn relay(&self, to: &str, method: &str, value: &Value) {
        self.relay_bytes(to, method, value.to_string().as_bytes())
            .await;
    }
    async fn relay_bytes(&self, to: &str, method: &str, body: &[u8]) {
        let mut relay = json!({"destination":self.record["shared"][to],"method":method,
            "body":hex::encode(body)});
        // The relay attaches the method's fixed tariff, if any.
        let tariff = tee_seller::tariff(method_id(method));
        if tariff > 0 {
            relay["shells"] = json!(tariff.to_string());
        }
        self.call(
            "user",
            self.gosh(),
            "stand.relay",
            relay.to_string().as_bytes(),
            method,
        )
        .await;
    }
    /// One more block, without an event of the market.
    async fn block(&self) {
        let verifier = self.shared("tee_verifier_snp");
        self.send("user", &verifier, "receive", b"{}", 0).await;
    }
    /// Moves the chain's time on.
    async fn forward(&self, seconds: u64) {
        self.move_clocks(seconds);
        self.block().await;
    }
    /// The chain goes on while nothing happens: P10 counts the lag of a view from its newest block.
    async fn blocks(&self) {
        loop {
            tokio::time::sleep(BLOCK).await;
            self.block().await;
        }
    }
    /// Reads the events of the stand up to now.
    async fn read(&self) {
        let events = self.events.next_events().await.unwrap().events;
        *self.seen.lock().unwrap() = events;
    }
    /// Waits until `wanted` finds `what` in the events.
    async fn wait<T>(&self, what: &str, wanted: impl Fn(&[Event]) -> Option<T>) -> T {
        let read = async {
            loop {
                if let Some(found) = wanted(&self.seen.lock().unwrap()) {
                    return found;
                }
                self.read().await;
            }
        };
        if let Ok(found) = tokio::time::timeout(MARKET_OBSERVATION, read).await {
            return found;
        }
        let seen = self.seen.lock().unwrap();
        for event in &seen[seen.len().saturating_sub(16)..] {
            println!(
                "{} {} {}",
                hex::encode(event.source),
                event.name,
                event.data
            );
        }
        if let Some(mode) = self.record["priority_setup"]
            .as_str()
            .or(self.record["priority_scenario"].as_str())
        {
            if let Some(trace) = &self.book_trace {
                let book = hex::encode(self.book());
                let (wallet, _) = self.wallet("developer");
                let confirmed: Vec<_> = seen
                    .iter()
                    .filter(|e| {
                        e.source == wallet
                            && e.name == "tee.wallet.sent"
                            && e.data["to"] == book
                            && e.data["value"] == self.fee("start_book").to_string()
                    })
                    .map(|e| json!({"event": hex::encode(&e.id), "fields": e.data}))
                    .collect();
                println!("{} P7 cut={what:?} canonical_book={book}, native_funding={confirmed:?}, seller_actions={:?}",
                    priority::case_id(mode), trace.lock().unwrap());
            }
            panic!(
                "{} INCONCLUSIVE: no native witness for {what}",
                priority::case_id(mode)
            );
        }
        panic!("no {what}");
    }
    /// Waits for the newest event `name` of `source` that `wanted` accepts.
    async fn event(&self, source: [u8; 64], name: &str, wanted: impl Fn(&Value) -> bool) -> Event {
        let of = |e: &&Event| e.source == source && e.name == name && wanted(&e.data);
        let event = self
            .wait(name, |events| events.iter().rev().find(of).cloned())
            .await;
        println!("{name} {}", event.data);
        event
    }
    /// The stream contracts of the book whose deploy has neither ended nor failed.
    fn open_streams(&self) -> Vec<[u8; 64]> {
        let book = self.book();
        let seen = self.seen.lock().unwrap();
        let of_book = seen.iter().filter(|e| e.source == book);
        let gone: Vec<_> = of_book
            .clone()
            .filter(|e| ["tee.stream.ended", "tee.stream.failed"].contains(&e.name.as_str()))
            .map(|e| bytes::<64>(&e.data, "stream"))
            .collect();
        of_book
            .filter(|e| e.name == "tee.stream.deployed")
            .filter_map(|e| buyer::decode_terms(book, &e.data))
            .map(|terms| terms[..64].try_into().unwrap())
            .filter(|stream| !gone.contains(stream))
            .collect()
    }
    /// How many calls with this method the seller wallet made to `to`, as the chain shows them: the
    /// event that the call's rule makes `to` or the book emit, or the wallet's `tee.call.failed`.
    fn sent(&self, to: [u8; 64], method: &str) -> usize {
        self.sent_in(&self.seen.lock().unwrap(), to, method)
    }
    /// The same count in `events`.
    fn sent_in(&self, events: &[Event], to: [u8; 64], method: &str) -> usize {
        let (wallet, _) = self.wallet("developer");
        let (to_hex, ours, book) = (hex::encode(to), hex::encode(wallet), self.book());
        let of_to = |e: &Event, name: &str| e.source == to && e.name == name;
        let of_book = |e: &Event, name: &str| {
            e.source == book && e.name == name && e.data["stream"] == to_hex
        };
        let accepted = |e: &Event| match method {
            // B2, V3, S9.
            "market.sell" => of_to(e, "tee.offer.stored") && e.data["seller_wallet"] == ours,
            "tee.challenge" => of_to(e, "tee.challenge") && e.data["caller"] == ours,
            "tee.stream.handover" => of_to(e, "tee.stream.handover"),
            // S3, B6: the one result event of a request.
            "stream.invoice" => of_book(e, "tee.request.closed"),
            // S5, B12: the first `close` starts the closing time, the second one ends the deal.
            "stream.close" => of_to(e, "tee.stream.closing") || of_book(e, "tee.stream.ended"),
            _ => unreachable!("{method}"),
        };
        let refused = |e: &Event| {
            e.source == wallet
                && e.name == "tee.call.failed"
                && e.data["to"] == to_hex
                && e.data["method"] == method_id(method)
        };
        events.iter().filter(|e| accepted(e) || refused(e)).count()
    }
    /// W1: how many messages the seller wallet sent to `to`, by its `tee.wallet.sent` events.
    fn calls_to(&self, to: [u8; 64]) -> usize {
        let (wallet, _) = self.wallet("developer");
        let seen = self.seen.lock().unwrap();
        let of = |e: &&Event| {
            e.source == wallet && e.name == "tee.wallet.sent" && e.data["to"] == hex::encode(to)
        };
        seen.iter().filter(of).count()
    }
    /// W2: waits until `wallet` received exactly these amounts of SHELL from `from`.
    async fn received(&self, wallet: [u8; 64], from: [u8; 64], shells: &[u128]) {
        let of =
            |events: &[Event]| (received(events, wallet, from) == amounts(shells)).then_some(());
        self.wait("tee.received", of).await;
        println!("tee.received {shells:?}");
    }
    /// C1: the live offer of the miner's seller program, as the events of the book give it.
    async fn offer(&self, miner: [u8; 32]) -> Offer {
        let live = |events: &[Event]| {
            let of_miner = |e: &&Event| {
                e.source == self.book()
                    && e.name == "tee.offer.stored"
                    && e.data["miner_pubkey"] == hex::encode(miner)
                    && e.data["provider"] == hex::encode(buyer::digest(profile_of(MODEL)))
            };
            let stored = Offer::stored(&events.iter().rev().find(of_miner)?.data)?;
            let deleted = |e: &Event| deleted(&self.book(), &stored, e);
            let live = stored.expires_at > self.now() + 30 && !events.iter().any(deleted);
            live.then_some(stored)
        };
        self.wait("offer", live).await
    }
    /// The current `tee.params.tuning` and `tee.params.market` values.
    async fn values(&self) -> [Value; 2] {
        let mut values = [Value::Null, Value::Null];
        for (value, name) in values.iter_mut().zip(["tuning", "market"]) {
            let event = format!("tee.params.{name}");
            let event = self.event(self.shared("parameters"), &event, |_| true);
            *value = event.await.data[name].clone();
        }
        values
    }
    /// C2: the first money of a deal, which pays 2 x DEAL_AHEAD requests.
    fn deal_money(&self, offer: &Offer, [tuning, market]: &[Value; 2]) -> u128 {
        let ahead = tuning["deal_ahead"].as_u64().unwrap();
        let requests = (2 * u128::from(ahead)).max(1);
        let duration = |name: &str| u32::try_from(market[name].as_u64().unwrap()).unwrap();
        let fees = self.fees();
        let native = tee_market_api::economics::deal_minimum_funding(
            fees.deploy,
            fees.rent_per_day,
            fees.payout,
            tee_market_api::STREAM_TERMINAL_ROUTES,
            duration("closing_s"),
            duration("stream_idle_s"),
        )
        .unwrap();
        native + requests * self.money(offer, market).cost(None)
    }
    /// C10: the count of a deal with the offer before its events.
    fn money(&self, offer: &Offer, market: &Value) -> Money {
        let value = |name: &str| market[name].as_u64().unwrap();
        let fees = self.fees();
        let commission_bp = value("commission_bp");
        Money::new(
            offer.prices,
            offer.context_length,
            commission_bp,
            [value("closing_s"), value("stream_idle_s")],
            &fees,
        )
    }
}

fn next_payment(data: &Value, book: [u8; 64], funded: u128) -> bool {
    data["to"] == hex::encode(book)
        && data["value"] == (funded + tee_market_api::BOOK_FEE).to_string()
}

fn fee_fixture() -> Stand {
    Stand::from_record(json!({
        "endpoint":"http://127.0.0.1:1",
        "time": 0,
        "fees":{
            "rent_per_day": Fees::MARKET.rent_per_day,
            "payout": tee_market_api::PAYOUT_FEE,
            "work": Fees::MARKET.work,
            "deploy": Fees::MARKET.deploy,
        },
    }))
}

#[test]
fn a_free_offer_in_the_stand_funds_the_book_minimum_and_two_invoice_reports() {
    let stand = fee_fixture();
    let offer = Offer {
        seller_wallet: [0; 64],
        wallet_pubkey: [0; 32],
        miner_pubkey: [0; 32],
        tls_spki_sha256: [0; 32],
        prices: [0; 3],
        provider: profile_of(MODEL).to_owned(),
        context_length: 4096,
        signed_at: 1,
        offer_sig: [0; 64],
        expires_at: 300,
        add_slots: 1,
        slot_backing: 0,
        boost: [0; 2],
        protected: None,
    };
    let [closing_s, stream_idle_s] = [1_200, 3_600];
    let values = [
        json!({"deal_ahead": 1}),
        json!({"closing_s": closing_s, "stream_idle_s": stream_idle_s, "commission_bp": 50}),
    ];
    // C2, G8, S3: both invoices need a report route even at zero pay.
    let minimum =
        tee_market_api::economics::checked_min_order_money_for(0, closing_s, stream_idle_s)
            .unwrap();
    assert_eq!(
        stand.deal_money(&offer, &values),
        minimum + 2 * tee_market_api::ROUTE
    );
}

#[test]
fn ordinary_backing_returns_pay_only_the_native_transfer_route() {
    let stand = fee_fixture();
    let backing = tee_market_api::economics::offer_deal_fee(1_200, 3_600);
    assert_eq!(
        stand.handover_return(backing),
        backing - tee_market_api::PAYOUT_FEE
    );
}

#[test]
fn next_matches_the_wallet_attachment_including_the_fixed_book_fee() {
    let book = [7; 64];
    let funded = 1_000_000;
    let attached =
        json!({"to": hex::encode(book), "value": (funded + tee_market_api::BOOK_FEE).to_string()});
    assert!(next_payment(&attached, book, funded));
    let without_fee = json!({"to": hex::encode(book), "value": funded.to_string()});
    assert!(!next_payment(&without_fee, book, funded));
}

/// W2: the amounts that `wallet` received from `from`, as its `tee.received` events give them.
fn received(events: &[Event], wallet: [u8; 64], from: [u8; 64]) -> Vec<String> {
    let of = |e: &&Event| {
        e.source == wallet && e.name == "tee.received" && e.data["from"] == hex::encode(from)
    };
    let amounts = |e: &Event| e.data["amounts"].as_str().unwrap().to_owned();
    events.iter().filter(of).map(amounts).collect()
}
/// W2: these amounts of SHELL, as `tee.received` gives them.
fn amounts(shells: &[u128]) -> Vec<String> {
    let amount = |shells: &u128| [&2u32.to_le_bytes()[..], &shells.to_le_bytes()].concat();
    shells
        .iter()
        .map(|shells| hex::encode(amount(shells)))
        .collect()
}

/// §5.9: the buyer wallet of the stand identity `role` and the stand's events, through which the
/// buyer client reaches the chain.
struct StandWallet {
    stand: Arc<Stand>,
    role: String,
    events: StandChain,
    proofs: StandProofs,
    gate: Option<Arc<priority::OrderGate>>,
}

impl StandWallet {
    fn new(
        stand: Arc<Stand>,
        role: &str,
        address: [u8; 64],
        gate: Option<Arc<priority::OrderGate>>,
    ) -> Self {
        let endpoint = &stand.endpoint;
        Self {
            events: StandChain::new(endpoint.clone(), address).unwrap(),
            proofs: StandProofs::new(endpoint.clone()).unwrap(),
            stand,
            role: role.to_owned(),
            gate,
        }
    }
}

pub(super) fn stand_opening_wallet(endpoint: String) -> Arc<dyn buyer::Wallet> {
    let stand = Arc::new(Stand::from_record(json!({"endpoint": endpoint, "time": 0})));
    Arc::new(StandWallet::new(stand, BUYER, [0; 64], None))
}

#[async_trait]
impl buyer::Wallet for StandWallet {
    /// X1: the stand's view of the account, as the Block Manager account read gives it.
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        let address = format!(
            "{}:{}",
            hex::encode(&account[..32]),
            hex::encode(&account[32..])
        );
        let reply = self
            .stand
            .command("inspect", &["--account", &address])
            .await;
        hex::decode(reply["raw_state"].as_str()?).ok()
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.proofs.initialized_stream(book, stream, counter).await
    }
    async fn deploy(&self) {
        // The stand deploys the other identities' wallets itself.
        if self.role == BUYER {
            self.stand.deploy_wallet().await;
        }
    }
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> buyer::Sent {
        if method == "market.reclaim" {
            *self.stand.reclaim.lock().unwrap() = Some(fields.clone());
        }
        if method == "market.order" {
            if let Some(gate) = &self.gate {
                gate.selecting(to, &fields, value).await;
            }
        }
        let reply = self
            .stand
            .send(&self.role, &to, method, &fields, value)
            .await;
        let nonce = self.events.committed_send_nonce(&reply, &to);
        if method == "market.order" {
            if let Some(gate) = &self.gate {
                gate.submitted(to, fields, value, nonce).await;
            }
        }
        buyer::Sent::Unknown(nonce)
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.events.account_balance(&account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        let update = self.events.next_events().await.unwrap();
        if let Some(gate) = &self.gate {
            gate.hold_handover(&update.events).await;
        }
        (update.events, update.block_time_ms / 1000)
    }
}

/// Waits until the buyer client's view gives what `wanted` finds.
async fn seen<T>(buyer: &Buyer, what: &str, wanted: impl Fn(&View) -> Option<T>) -> T {
    let within = Duration::from_secs(240);
    tokio::time::timeout(within, buyer.wait(wanted))
        .await
        .expect(what)
}
/// The newest event `name` of `source` that `wanted` accepts, once the buyer client read it.
async fn event(
    buyer: &Buyer,
    source: [u8; 64],
    name: &str,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    let found = |view: &View| Some(view.newest(source, name, &wanted)?.data.clone());
    let data = seen(buyer, name, found).await;
    println!("{name} {data}");
    data
}
/// C0: the body of a call of the session, which asks for the stream.
fn call(session: &str) -> Value {
    json!({"model":MODEL,"messages":[],"stream":true,"session_id":session})
}
/// C0: the answer of the buyer client to a call of the application.
async fn ask(buyer: &Arc<Buyer>, body: Value) -> Reply {
    let within = Duration::from_secs(240);
    tokio::time::timeout(within, buyer.chat(body, None))
        .await
        .expect("an answer")
}
/// C0, C4, C8: the stream of a call of the session once the seller program serves it: the number
/// of its request, its start and the rest to read.
async fn streaming(buyer: &Arc<Buyer>, session: &str) -> (u64, Vec<u8>, reqwest::Response) {
    let stream = async {
        loop {
            match ask(buyer, call(session)).await {
                Reply::Stream(read, rest) => {
                    let n = buyer.deal(session, MODEL).unwrap().next() - 1;
                    return (n, read, rest);
                }
                // P14: the seller program is not ready, or it has not read the deal's money yet.
                Reply::Json(402 | 503, _) => tokio::time::sleep(Duration::from_secs(1)).await,
                reply => panic!("{reply:?}"),
            }
        }
    };
    let within = Duration::from_secs(240);
    tokio::time::timeout(within, stream)
        .await
        .expect("a stream")
}
/// A call of the session served to its end, and the number of its request.
async fn served(buyer: &Arc<Buyer>, session: &str) -> u64 {
    let (n, _, rest) = streaming(buyer, session).await;
    rest.bytes().await.unwrap();
    n
}
/// C1, C2: the deal of the session with the seller of the miner `sign`, and the number of its first
/// request, once that request was served.
async fn dealt(buyer: &Arc<Buyer>, sign: [u8; 32], session: &str) -> (Arc<Open>, u64) {
    candidate(buyer, sign).await;
    let n = served(buyer, session).await;
    (buyer.deal(session, MODEL).unwrap(), n)
}
/// C1: the offer of the miner `sign`, once it is a candidate of the buyer client.
async fn candidate(buyer: &Buyer, sign: [u8; 32]) -> Offer {
    let of = |view: &View| {
        let mut offers = buyer.candidates(view, MODEL).into_iter();
        offers.find(|offer| offer.miner_pubkey == sign)
    };
    seen(buyer, "the candidate", of).await
}
/// B6, as the buyer client reads it: the result of request `n` of the deal: status, code, input,
/// output, cached and amount.
async fn closed(buyer: &Buyer, deal: &Open, n: u64) -> [u64; 6] {
    let stream = hex::encode(deal.deal.stream);
    let of = |data: &Value| data["stream"] == stream && data["n"] == n;
    let closed = event(buyer, deal.book, "tee.request.closed", of).await;
    let amount = closed["amount"].as_str().unwrap().parse().unwrap();
    let number = |name: &str| closed[name].as_u64().unwrap();
    let [status, code, input, output, cached] =
        ["status", "code", "input", "output", "cached"].map(number);
    [status, code, input, output, cached, amount]
}
/// B5: the terms of the newest deal of the buyer wallet in the book, as the buyer client reads it.
fn ordered(view: &View, book: [u8; 64], wallet: [u8; 64]) -> Option<Vec<u8>> {
    view.events
        .iter()
        .rev()
        .filter(|e| e.source == book && e.name == "tee.stream.deployed")
        .filter_map(|e| buyer::decode_terms(book, &e.data))
        .find(|terms| terms[128..192] == wallet)
}
/// Another address of the listener at `to`.
async fn other_address(to: String) -> String {
    let listener = listen().await;
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut there = tokio::net::TcpStream::connect(&to).await.unwrap();
            tokio::spawn(
                async move { tokio::io::copy_bidirectional(&mut stream, &mut there).await },
            );
        }
    });
    address
}

/// The stand of a seller program, which takes no message of its wallet while it is `down`.
struct Link {
    stand: StandChain,
    /// The stand's calls, one at a time.
    calls: Arc<tokio::sync::Mutex<()>>,
    down: AtomicBool,
    refused: Mutex<Vec<String>>,
    /// The program's event view has no handover yet.
    behind: AtomicBool,
    /// A snapshot can be held while the test submits orders against the same offer funds.
    reads: tokio::sync::RwLock<()>,
    ran: Ran,
    /// The stand identity of its wallet, which names its calls in `ran`.
    role: String,
    observations: priority::SellerReads,
    sells: Mutex<Vec<SellSubmission>>,
    books: BTreeMap<String, [u8; 64]>,
    canonical_book: [u8; 64],
    book_funding: u128,
    book_trace: Option<Arc<Mutex<Vec<Value>>>>,
    /// The miner's operator API, read passively (T §9.1) when a `sell` reaches this boundary.
    operator: Option<(reqwest::Client, String)>,
}
#[derive(Clone, Debug)]
struct SellSubmission {
    nonce: u64,
    destination: [u8; 64],
    offer: Value,
    /// The `signed_at` of the call, beside its `offer`.
    signed_at: Value,
    /// The passive §9.1 probe entry of `MODEL` before the `sell` was forwarded.
    probe: Value,
}
/// T §9.1, a passive read: the probe entry of `MODEL` in the operator status.
async fn passive_probe((client, operator): &(reqwest::Client, String)) -> Value {
    let status = client.get(format!("{operator}/v1/status")).send().await;
    let status: Value = status.unwrap().json().await.unwrap();
    status["profiles"][profile_of(MODEL)]["probe"][MODEL].clone()
}
impl Link {
    fn book_observation(&self, observation: Value) {
        if let Some(trace) = &self.book_trace {
            trace.lock().unwrap().push(observation);
        }
    }
}

#[async_trait]
impl Chain for Link {
    fn wallet_public_key(&self, wallet: &[u8]) -> Result<[u8; 32], String> {
        self.stand.wallet_public_key(wallet)
    }
    fn observe_seller(&self, wallet: [u8; 64], key: &[u8; 32], release: Option<&NetworkRelease>) {
        self.stand.observe_seller(wallet, key, release);
    }
    fn book_address(&self, model: &str) -> Option<[u8; 64]> {
        self.books.get(model).copied()
    }
    fn market(&self) -> Option<tee_market_api::Shared> {
        self.stand.market()
    }
    async fn native_account(
        &self,
        account: [u8; 64],
    ) -> Result<Option<tee_seller::NativeAccount>, String> {
        self.stand.native_account(account).await
    }
    async fn account_events(
        &self,
        account: [u8; 64],
        name: &str,
        from: u64,
        nonce: Option<u64>,
    ) -> Result<Vec<Event>, String> {
        self.stand.account_events(account, name, from, nonce).await
    }
    async fn block_seq_no(&self) -> Result<u64, String> {
        self.stand.block_seq_no().await
    }

    async fn wallet_balance(&self, wallet: [u8; 64]) -> Option<u128> {
        self.stand.wallet_balance(wallet).await
    }

    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let _read = self.reads.read().await;
        self.observations.finished_batch();
        let mut update = self.stand.next_events().await?;
        if self.book_trace.is_some() {
            let book = hex::encode(self.canonical_book);
            let amount = self.book_funding.to_string();
            for event in update.events.iter().filter(|event| {
                event.name == "tee.wallet.sent"
                    && event.data["to"] == book
                    && event.data["value"] == amount
            }) {
                let observation = json!({"action":"wallet funding delivered to seller view",
                    "wallet":hex::encode(event.source), "event":hex::encode(&event.id),
                    "nonce_ms":event.data["nonce"], "block":event.block_time});
                if let Some(trace) = &self.book_trace {
                    let mut trace = trace.lock().unwrap();
                    if !trace.contains(&observation) {
                        trace.push(observation);
                    }
                }
            }
        }

        if self.behind.load(Ordering::SeqCst) {
            update.events.retain(|e| e.name != "tee.stream.handover");
        }
        self.observations.batch(&update);
        Ok(update)
    }
    async fn lookup_deal(&self, deal: [u8; 64]) -> Result<ChainUpdate, String> {
        self.observations.lookup(deal);
        self.stand.lookup_deal(deal).await
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        let balance = self.stand.stream_balance(stream).await;
        self.observations.balance(stream, balance);
        balance
    }

    async fn frozen(&self, account: [u8; 64]) -> Option<bool> {
        self.stand.frozen(account).await
    }

    async fn idle_boost_eligible(&self, endpoint: [u8; 32], from: u64, through: u64) -> bool {
        self.stand
            .idle_boost_eligible(endpoint, from, through)
            .await
    }
    async fn wallet_send(
        &self,
        wallet: &[u8],
        nonce_ms: u64,
        call: WalletCall,
    ) -> Result<(), tee_seller::SendError> {
        if self.down.load(Ordering::SeqCst) {
            self.refused.lock().unwrap().push(call.method);
            return Err(tee_seller::SendError::Refused("down".into()));
        }
        let probe = match &self.operator {
            Some(operator) if call.method == "sell" => passive_probe(operator).await,
            _ => Value::Null,
        };
        let _call = self.calls.lock().await;
        let (start, method) = (Instant::now(), call.method.clone());
        self.observations.terminal_send(&call);
        if method == "sell" {
            self.sells.lock().unwrap().push(SellSubmission {
                nonce: nonce_ms,
                destination: call.to,
                offer: call.body["offer"].clone(),
                signed_at: call.body["signed_at"].clone(),
                probe,
            });
        }
        let funding = call.to == self.canonical_book
            && method == "receive"
            && call.value == self.book_funding;
        if funding {
            self.book_observation(json!({"action":"wallet funding entered","nonce_ms":nonce_ms}));
        }
        let sent = self.stand.wallet_send(wallet, nonce_ms, call).await;
        if funding {
            self.book_observation(json!({"action":"wallet funding returned","nonce_ms":nonce_ms,"result":format!("{sent:?}")}));
        }
        if self.observations.active() && method == "challenge" {
            println!("priority seller wallet challenge nonce={nonce_ms}, result={sent:?}");
        }
        if sent.is_ok() {
            let ran = (start, Instant::now(), format!("{} {method}", self.role));
            self.ran.lock().unwrap().push(ran);
        }
        sent
    }
    async fn book_account(&self, model: &str) -> Result<tee_seller::BookAccount, String> {
        if model == MODEL {
            self.book_observation(json!({"action":"book_account entered"}));
        }
        let result = self.stand.book_account(model).await;
        if model == MODEL {
            self.book_observation(
                json!({"action":"book_account returned","result":format!("{result:?}")}),
            );
        }
        result
    }
    async fn initialized(&self, account: [u8; 64]) -> Result<bool, String> {
        self.stand.initialized(account).await
    }
    async fn book_init_funding(&self) -> Result<u128, String> {
        self.book_observation(json!({"action":"book_init_funding entered"}));
        self.stand.book_init_funding().await
    }
    async fn deploy_book(&self, wallet: &[u8], model: &str) -> Result<(), tee_seller::SendError> {
        if model == MODEL {
            self.book_observation(json!({"action":"BookStep::Deploy entered"}));
        }
        let result = self.stand.deploy_book(wallet, model).await;
        if model == MODEL {
            self.book_observation(
                json!({"action":"BookStep::Deploy returned","result":format!("{result:?}")}),
            );
        }
        result
    }
}

#[tokio::test]
async fn the_stand_buyer_and_seller_read_the_native_shell_balance() {
    let address = |byte| format!("{}:{}", "ab".repeat(32), hex::encode([byte; 32]));
    let shells = u128::MAX - 1;
    let cases = [
        (
            address(1_u8),
            json!({"status": "ok", "balances": {"2": shells.to_string(), "7": "9"}}),
            Some(shells),
        ),
        (
            address(2),
            json!({"status": "ok", "balances": {"7": "9"}}),
            Some(0),
        ),
        (address(3), json!({"status": "ok"}), None),
        (
            address(4),
            json!({"status": "ok", "balances": {"2": "invalid"}}),
            None,
        ),
        (
            address(5),
            json!({"status": "error", "error": "account is absent"}),
            None,
        ),
    ];
    let replies = cases.clone();
    let router = axum::Router::new().route(
        "/command",
        axum::routing::post(move |axum::Json(request): axum::Json<Value>| {
            let replies = replies.clone();
            async move {
                assert_eq!(request["command"], "inspect");
                assert_eq!(request["args"][0], "--account");
                let (_, reply, _) = replies
                    .into_iter()
                    .find(|(address, _, _)| request["args"][1] == address.as_str())
                    .unwrap();
                axum::Json(reply)
            }
        }),
    );
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let stand = Arc::new(Stand::from_record(json!({"endpoint": endpoint, "time": 0})));
    let wallet = StandWallet::new(stand.clone(), BUYER, [0; 64], None);
    let seller = Link {
        stand: StandChain::new(endpoint, [0; 64]).unwrap(),
        calls: stand.calls.clone(),
        down: AtomicBool::default(),
        refused: Mutex::default(),
        behind: AtomicBool::default(),
        reads: tokio::sync::RwLock::default(),
        ran: stand.ran.clone(),
        role: "developer".to_owned(),
        observations: Default::default(),
        sells: Mutex::default(),
        books: BTreeMap::new(),
        canonical_book: [0; 64],
        book_funding: 0,
        book_trace: None,
        operator: None,
    };
    for (address, _, expected) in cases {
        let account = account(&address);
        let reads = tokio::join!(
            buyer::Wallet::balance(&wallet, account),
            seller.stream_balance(account)
        );
        assert_eq!(reads, (expected, expected), "balance at {address}");
    }
    server.abort();
}

/// GOSH Sandbox §2 on the stand: buyer B's chain link. The stand signs each external deploy with
/// its developer identity and `sandbox::verify` takes that signer as the customer, so the customer
/// key is the developer key and its canonical wallet is the seller wallet. Its sends carry their
/// own nonce, which the seller program does not track.
struct CustomerLink {
    chain_time: Arc<Stand>,
    stand: StandChain,
    proofs: Arc<StandProofs>,
    key: Vec<u8>,
    pubkey: [u8; 32],
    order_code: [u8; 32],
    calls: Arc<tokio::sync::Mutex<()>>,
    overlap: Option<Arc<priority::RentalGate>>,
    nonce: AtomicU64,
}
impl CustomerLink {
    fn new(
        stand: &Arc<Stand>,
        proofs: Arc<StandProofs>,
        overlap: Option<Arc<priority::RentalGate>>,
    ) -> Self {
        let (wallet, key) = stand.wallet(CUSTOMER_B);
        let pubkey = StandChain::new(stand.endpoint.clone(), wallet)
            .unwrap()
            .wallet_public_key(&key)
            .unwrap();
        Self {
            chain_time: stand.clone(),
            stand: StandChain::new(stand.endpoint.clone(), wallet).unwrap(),
            proofs,
            key: key.to_vec(),
            pubkey,
            order_code: bytes::<128>(&stand.record["sandbox"], "order_code")[..32]
                .try_into()
                .unwrap(),
            calls: stand.calls.clone(),
            overlap,
            nonce: AtomicU64::new(0),
        }
    }
    /// W1, P19: the chain time in milliseconds, after every earlier nonce of this link.
    fn nonce_ms(&self) -> u64 {
        let now = self.chain_time.now() * 1000;
        let last = self.nonce.fetch_max(now, Ordering::SeqCst);
        if last < now {
            now
        } else {
            self.nonce.fetch_add(1, Ordering::SeqCst) + 1
        }
    }
    async fn send(&self, call: WalletCall) -> tee_seller::sandbox::Outcome {
        self.send_with_nonce(call).await.0
    }
    async fn send_with_nonce(
        &self,
        call: WalletCall,
    ) -> (tee_seller::sandbox::Outcome, Option<u64>) {
        let _call = self.calls.lock().await;
        let nonce = self.nonce_ms();
        let sent = self.stand.wallet_send(&self.key, nonce, call).await;
        (sandbox_client::sandbox::outcome(sent), Some(nonce))
    }
}
#[async_trait::async_trait]
impl sandbox_client::sandbox::Chain for CustomerLink {
    async fn fund(
        &self,
        to: &[u8; 64],
        value: u128,
    ) -> (tee_seller::sandbox::Outcome, Option<(String, String)>) {
        let call = WalletCall {
            to: *to,
            method: "receive".into(),
            body: json!({}),
            value,
        };
        let sent = self.send(call).await;
        // The stand answers every message at once: it queues none.
        (sent, None)
    }
    async fn deploy(
        &self,
        order: &sandbox_client::order::Prepared,
    ) -> (tee_seller::sandbox::Outcome, Option<(String, String)>) {
        let _call = self.calls.lock().await;
        let deployed = self
            .stand
            .deploy_order(
                &self.key,
                self.order_code,
                &order.salt,
                &order.init_bytes,
                self.pubkey,
            )
            .await;
        // The stand answers every message at once: it queues none.
        (sandbox_client::sandbox::outcome(deployed), None)
    }
    async fn close(
        &self,
        order: &[u8; 64],
    ) -> (
        tee_seller::sandbox::Outcome,
        Option<u64>,
        Option<(String, String)>,
    ) {
        let (sent, nonce) = self
            .send_with_nonce(tee_seller::sandbox::close_call(order))
            .await;
        // The stand answers every message at once: it queues none.
        (sent, nonce, None)
    }
    async fn events(
        &self,
        order: &[u8; 64],
        after: Option<String>,
    ) -> sandbox_client::Result<(
        Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
        Option<String>,
    )> {
        let rows = self
            .proofs
            .proved(Some(order), None, after)
            .await
            .map_err(sandbox_client::Error::Transport)?;
        if let Some(overlap) = &self.overlap {
            for (event, _) in &rows.0 {
                if event.event_name == "tee.sandbox.order_created" {
                    overlap.observed(1, "authenticated Sandbox order creation", order);
                }
                if event.event_name == "tee.sandbox.lease_delivered" {
                    overlap.observed(2, "authenticated Sandbox Delivery", order);
                }
            }
        }
        Ok(rows)
    }
    async fn proved(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
        after: Option<String>,
    ) -> sandbox_client::Result<(
        Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>,
        Option<String>,
    )> {
        self.proofs
            .proved(Some(account), name, after)
            .await
            .map_err(sandbox_client::Error::Transport)
    }
    async fn account(
        &self,
        address: &[u8; 64],
    ) -> sandbox_client::Result<sandbox_client::sandbox::Account> {
        use sandbox_client::sandbox::Account;
        let code = self
            .stand
            .account_code(address)
            .await
            .map_err(sandbox_client::Error::Transport)?;
        let Some(initialized) = code else {
            return Ok(Account::Absent);
        };
        let shell = self.stand.account_balance(address).await.ok_or_else(|| {
            sandbox_client::Error::Transport("Sandbox order SHELL balance unavailable".into())
        })?;
        if initialized {
            return Ok(Account::Initialized { shell });
        }
        if shell > 0 {
            if let Some(overlap) = &self.overlap {
                overlap.observed(0, "native Sandbox prefund", address);
            }
        }
        Ok(Account::Uninitialized { shell })
    }
    async fn newest_block_time(&self) -> sandbox_client::Result<u64> {
        self.proofs
            .newest_block_time()
            .await
            .map_err(sandbox_client::Error::Transport)
    }
    fn block_production(&self) -> Duration {
        BLOCK
    }
    fn wallet_pubkey(&self) -> sandbox_client::Result<[u8; 32]> {
        Ok(self.pubkey)
    }
}

/// GOSH Sandbox in the trade step: the stand's NetworkRelease, the K3-admitted daughter release
/// and the module route of the seller's daughters.
struct SandboxWorld {
    release: NetworkRelease,
    manifest: Vec<u8>,
    profile: Profile,
    hosting: Option<SandboxHosting>,
}

/// The running deployment module of the stand's operator and its hosting provider, whose machines
/// run the real supervisor with synthetic SNP reports (`sandbox-hosting-double`, test code only).
struct SandboxHosting {
    stand: Arc<Stand>,
    vpsbg: Arc<Vpsbg>,
    module: Arc<AttestedModule>,
    /// The FUEL fee of one stand message, in SHELL.
    fuel_fee: u64,
}

impl SandboxHosting {
    /// The module of the stand's identity `user`, which step 5 registered, started again with the
    /// daughter release of `world`.
    async fn start(stand: &Arc<Stand>, world: &SandboxWorld) -> Self {
        let vpsbg = Vpsbg::start(vpsbg::Daughters {
            release: world.release,
            endpoint: stand.endpoint.clone(),
            profile: world.profile,
            verifier_wasm: verifier_wasm(stand),
            nitro_verifier_wasm: nitro_verifier_wasm(stand),
        });
        let vpsbg = vpsbg.await.unwrap();
        let seed = [0x33; 32];
        let (wallet, key) = stand.wallet("user");
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
        assert_eq!(signer.verifying_key().to_bytes(), key);
        let on = module::Stand {
            endpoint: stand.endpoint.clone(),
            gosh: account(stand.gosh()),
            package_ids: bytes(&stand.record, "ids"),
            nitro_verifier: stand.shared("tee_verifier_nitro"),
            code_store: stand.shared("code_store"),
            module_release: bytes(&stand.record, "module_release"),
            seed,
            wallet,
            calls: stand.calls.clone(),
        };
        let module = module::start(&on, &world.manifest, &vpsbg).await.unwrap();
        let state = stand.command("inspect", &[]).await;
        let config = |name: &str| state["local_config"][name].as_u64().unwrap();
        Self {
            stand: stand.clone(),
            vpsbg,
            module: Arc::new(module),
            fuel_fee: config("max_message_execution_fuel").div_ceil(config("fuel_per_shell")),
        }
    }

    /// GOSH Sandbox §3: the seller program's own module route.
    fn route(&self, world: &SandboxWorld, market: Arc<StandSandboxMarket>) -> ModuleRoute {
        let seller = ed25519_dalek::SigningKey::from_bytes(&SELLER_SEED);
        assert_eq!(
            seller.verifying_key().to_bytes(),
            self.stand.wallet("developer").1
        );
        let hosting = ModuleHosting::new(
            world.release,
            Target {
                operator: account(self.stand.gosh())[32..].try_into().unwrap(),
                manifest: DaughterManifest::from_canonical(&world.manifest).unwrap(),
            },
            seller,
            self.module.clone(),
            Arc::new(OrderingWallets {
                stand: self.stand.clone(),
                market,
                fuel_fee: self.fuel_fee,
            }),
            Tls::webpki().unwrap(),
            STORAGE,
        );
        ModuleRoute {
            hosting: hosting.unwrap(),
            vpsbg: self.vpsbg.clone(),
        }
    }
}

/// The ordering wallets of the seller on the stand, which signs for each with the seed that
/// `ModuleHosting` derives (`stand_bridge.py`, `signing`).
struct OrderingWallets {
    stand: Arc<Stand>,
    market: Arc<StandSandboxMarket>,
    fuel_fee: u64,
}

impl OrderingWallets {
    /// The external message `args` of the key of `seed`, at the stand's time.
    async fn signed(
        &self,
        command: &str,
        seed: &[u8; 32],
        args: Vec<String>,
    ) -> Result<Value, String> {
        let _call = self.stand.calls.lock().await;
        let time = self.stand.now();
        let mut args: Vec<Value> = args.into_iter().map(Value::from).collect();
        for (name, value) in [
            ("--block-time", time),
            ("--created-at", time),
            ("--expire-at", time + 300),
            ("--fuel-fee-shells", self.fuel_fee),
        ] {
            args.extend([name.into(), value.to_string().into()]);
        }
        args.extend(["--identity".into(), "user".into()]);
        let body = json!({"command":command,"args":args,"seed":hex::encode(seed)});
        let stand = &self.stand;
        let sent = stand
            .client
            .post(format!("{}/command", stand.endpoint))
            .json(&body);
        let reply: Value = sent.send().await.unwrap().json().await.unwrap();
        if reply["status"] == "ok" {
            return Ok(reply);
        }
        println!(
            "the ordering wallet's {command} is refused: {}",
            reply["error"]
        );
        Err(reply["error"].to_string())
    }
}

#[async_trait::async_trait]
impl OrderingChain for OrderingWallets {
    async fn finalized_time(&self) -> Result<u64, String> {
        Ok(self.stand.now())
    }

    async fn events(
        &self,
        account: &[u8; 64],
        name: Option<&str>,
    ) -> Result<Vec<(tee_event_proof::Event, tee_event_proof::Inbound)>, String> {
        Ok(self
            .market
            .proofs
            .proved(Some(account), name, None)
            .await?
            .0)
    }
    async fn account(&self, address: &[u8; 64]) -> Result<(Account, Option<Rent>), String> {
        let events = &self.stand.events;
        let Some(initialized) = events.account_code(address).await? else {
            return Ok((Account::Absent, None));
        };
        let shell = events.account_balance(address).await;
        let shell = shell.ok_or("no SHELL balance of the ordering wallet")?;
        let account = if initialized {
            Account::Initialized { shell }
        } else {
            Account::Uninitialized { shell }
        };
        Ok((account, self.market.proofs.rent(address).await?))
    }
    async fn fund(&self, call: WalletCall) -> Submission {
        tee_seller::sandbox_run::Market::send(&*self.market, call).await
    }
    async fn init(&self, seed: &[u8; 32]) {
        let signer = ed25519_dalek::SigningKey::from_bytes(seed);
        let record = &self.stand.record;
        let args = [
            "--selected-code-id",
            record["wallet_code"].as_str().unwrap(),
            "--check-memory",
            "--salt-hex",
            &hex::encode(signer.verifying_key().to_bytes()),
            "--init-json",
            &json!(format!("0x{}", record["ids"].as_str().unwrap())).to_string(),
            "--owner-id",
            self.stand.gosh().split(':').next().unwrap(),
        ];
        // The account read of the next pass decides.
        let _ = self
            .signed("deploy", seed, args.map(str::to_owned).to_vec())
            .await;
    }
    async fn call(&self, seed: &[u8; 32], _nonce: u64, call: WalletCall) -> Submission {
        let signer = ed25519_dalek::SigningKey::from_bytes(seed);
        let release = &self.market.release;
        let (network, vector) = (&release.network, &release.market_package_vector);
        let key = signer.verifying_key().to_bytes();
        let wallet = sbc3::wallet(network, vector, &key).unwrap();
        let body = call.send_body(self.fuel_fee.into()).unwrap();
        let args = [
            "--address",
            &format!(
                "{}:{}",
                hex::encode(&wallet[..32]),
                hex::encode(&wallet[32..])
            ),
            "--method",
            "wallet.send",
            "--args-json",
            // The stand adds the length of the body (G12).
            &json!(format!("0x{}", hex::encode(&body[4..]))).to_string(),
        ];
        let sent = self
            .signed("call", seed, args.map(str::to_owned).to_vec())
            .await;
        // The stand gives the message its own nonce (W1) and answers it at once.
        let nonce = sent.as_ref().ok().and_then(|reply| {
            let chain = StandChain::new(self.stand.endpoint.clone(), wallet).unwrap();
            chain.committed_send_nonce(reply, &call.to)
        });
        Submission {
            outcome: match sent {
                Ok(_) => tee_seller::sandbox::Outcome::Accepted,
                Err(_) => tee_seller::sandbox::Outcome::Refused,
            },
            nonce,
            status: None,
        }
    }
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        false
    }
    fn now_ms(&self) -> u64 {
        self.stand.now() * 1000
    }
    fn fuel_fee_shells(&self) -> u64 {
        self.fuel_fee
    }
    fn wallet_init_funding(&self) -> u128 {
        u128::from(self.fuel_fee)
            + tee_seller::network::ACCOUNT_INIT_FEE_SHELLS
            + tee_market_api::WALLET_BOOSTS_FUNDING
    }
}

/// The stand's SNP verifier executable, which opens its initial K4 selection (T §15).
fn verifier_wasm(stand: &Stand) -> Vec<u8> {
    std::fs::read(stand.record["verifier_snp"]["wasm"].as_str().unwrap()).unwrap()
}

/// The stand's Nitro verifier executable, which opens the one selection of that contract (K4).
fn nitro_verifier_wasm(stand: &Stand) -> Vec<u8> {
    std::fs::read(stand.record["verifier_nitro"]["wasm"].as_str().unwrap()).unwrap()
}

/// The stand's SNP verifier executable, whose policy in force admits the synthetic daughters.
fn daughter_trust(stand: &Stand) -> Trust {
    Trust {
        critical_at: 0,
        verifier_wasm: verifier_wasm(stand),
    }
}

impl SandboxWorld {
    /// The release of the stand's contracts; the seller's service, deployed externally by the
    /// seller key;
    /// the daughter release that GOSH admits and allows to its own deployment module, which runs.
    async fn new(stand: &Arc<Stand>) -> Self {
        let mut world = Self::of(stand);
        let release = world.release;
        let (seller_wallet, seller_key) = stand.wallet("developer");
        let service_code: [u8; 32] = bytes::<128>(&stand.record["sandbox"], "service_code")[..32]
            .try_into()
            .unwrap();
        // GOSH Sandbox X2: the seller key's external committed-code originator deploy of its
        // service (K1, owner_id the seller key, salt `tee.sandbox`), funded by its seller wallet.
        let init = sbc3::ServiceInit {
            network: release.network,
            vector: release.market_package_vector,
            seller_key,
            order_package: release.order_package,
            sponsor: release.sponsor,
        };
        assert_eq!(init.seller_wallet().unwrap(), seller_wallet);
        let address = init.address(&release.service_package).unwrap();
        stand
            .send("developer", &address, "receive", b"{}", 1_000_000_000)
            .await;
        stand
            .deploy_external(
                &service_code,
                sbc3::SERVICE_SALT,
                &init.to_bytes(),
                &seller_key,
            )
            .await;
        assert_eq!(stand.events.account_code(&address).await, Ok(Some(true)));
        // K3 (C11.6): GOSH admits the daughter release.
        let store = stand.shared("code_store");
        assert_eq!(
            tee_seller::daughter_chain::code_store(&release),
            Some(store)
        );
        let manifest = &world.manifest;
        let admit = json!({"release_id":hex::encode(daughter_release()),"platform":"snp",
            "manifest_sha256":hex::encode(sandbox_records::crypto::sha256(manifest)),
            "manifest":serde_json::from_slice::<serde_json::Value>(manifest).unwrap(),
            "network_release":serde_json::from_slice::<serde_json::Value>(&release.to_canonical()).unwrap()});
        stand
            .relay("code_store", "code_store.add_daughter", &admit)
            .await;
        stand
            .event(store, "tee.daughter_release.admitted", |_| true)
            .await;
        // R1, R7, Extensions X3: the operator's hosting entry of this daughter and the admission
        // of its orders to the serving module release.
        let opened = DaughterManifest::from_canonical(manifest).unwrap();
        let profile = hex::encode(opened.hosting_profiles[0].sha256());
        let price = &stand.record["price"];
        let hosting = json!({"hosting":[{"number":1,"name":"dummy","price":price},
            {"number":2,"name":module::PROVIDER,"price":price,"profile_sha256":profile}]});
        let operator = &stand.gosh()[65..];
        let allow = json!({"release_id":hex::encode(daughter_release()),"operator":operator,
            "service_binding_sha256":hex::encode(release.service_binding().sha256()),
            "hosting_profile_sha256":profile,"module_release_id":stand.record["module_release"],
            // The stand's one module release so far.
            "module_generation":1});
        let order = stand.shared("miner_order");
        stand
            .relay("miner_order", "miner.order.set_hosting", &hosting)
            .await;
        stand
            .relay("code_store", "code_store.allow_daughter_order", &allow)
            .await;
        stand
            .event(order, tee_seller::daughter_chain::ORDER_ADMITTED, |_| true)
            .await;
        world.hosting = Some(SandboxHosting::start(stand, &world).await);
        world
    }

    /// The same release and daughter release as `new`, without a chain action and a module: a
    /// later step reads what the trade step deployed and admitted.
    fn of(stand: &Stand) -> Self {
        let sandbox = &stand.record["sandbox"];
        let order = bytes::<128>(sandbox, "order_code");
        let service = bytes::<128>(sandbox, "service_code");
        let hash = |code: &[u8; 128], at: usize| -> [u8; 32] {
            code[at * 32..at * 32 + 32].try_into().unwrap()
        };
        let gosh: [u8; 32] = account(stand.gosh())[..32].try_into().unwrap();
        let release = NetworkRelease {
            network: gosh,
            market_package_vector: bytes(&stand.record, "ids"),
            service_package: hash(&service, 1),
            order_package: hash(&order, 1),
            sponsor: [0; 64],
            order_selected_code_id: hash(&order, 0),
            order_code_hash: hash(&order, 2),
            order_descriptor_hash: hash(&order, 3),
        };
        let profile = Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        };
        let artifacts = vpsbg::artifacts();
        let manifest = DaughterManifest {
            network_release_sha256: release.sha256(),
            release_id: daughter_release(),
            launch: sandbox_records::Launch::Uki {
                image_sha256: daughter_release(),
                measurements: sandbox_hosting_double::synthetic::measurements(daughter_release()),
                vlek_miner_release: None,
            },
            service_binding: release.service_binding(),
            source: sandbox_records::Source {
                snapshot_hash: [5; 32],
                build_inputs_sha256: [6; 32],
            },
            build_evidence_sha256: [7; 32],
            hosting_profiles: vec![sandbox_records::HostingProfile {
                provider_id: module::PROVIDER.into(),
                route: sandbox_records::Route::Module,
                platform: "snp".into(),
                launch: "uki".into(),
                adapter_release_id: module::adapter(),
                artifact_release_ids: vec![daughter_release()],
                api_manifest_sha256: [0x42; 32],
            }],
            profiles: vec![ProfileEntry { profile, artifacts }],
        }
        .to_canonical();
        Self {
            release,
            manifest,
            profile,
            hosting: None,
        }
    }

    /// The hosting provider whose machines run the daughters.
    fn vpsbg(&self) -> Arc<Vpsbg> {
        let hosting = self.hosting.as_ref().expect("the module runs");
        hosting.vpsbg.clone()
    }

    /// GOSH Sandbox §1: the seller's configuration of this world's profile, the stand's one
    /// slot and its price.
    fn config(&self, enabled: bool) -> SandboxConfigure {
        SandboxConfigure {
            enabled,
            profile: self.profile,
            min_price_per_minute: SANDBOX_PRICE,
            slots: 1,
        }
    }

    /// GOSH Sandbox §1: the seller wallet's own `sandbox.configure` of its service, sent on the
    /// stand without the SDK, and its committed `configured`.
    async fn configure_directly(&self, stand: &Stand, config: SandboxConfigure) {
        let (wallet, key) = stand.wallet("developer");
        let call = tee_seller::sandbox::configure_call(&self.release, &key, &config).unwrap();
        let service = call.to;
        stand.read().await;
        let newest = stand
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.source == wallet && e.name == "tee.wallet.sent")
            .filter_map(|e| e.data["nonce"].as_u64())
            .max();
        let nonce = (stand.now() * 1000).max(newest.map_or(0, |n| n + 1));
        let chain = StandChain::new(stand.endpoint.clone(), wallet).unwrap();
        chain.wallet_send(&key, nonce, call).await.unwrap();
        stand
            .event(service, "tee.sandbox.configured", |_| true)
            .await;
    }

    /// Interfaces §3: the appraiser of the daughter release from the proved K3 and SNP verifier
    /// events on the stand.
    async fn appraiser(&self, stand: &Stand, proofs: &StandProofs) -> DaughterAppraiser {
        let store = stand.shared("code_store");
        let verifier = stand.shared("tee_verifier_snp");
        let k3 = proofs.proved(Some(&store), None, None).await.unwrap().0;
        let snp = proofs.proved(Some(&verifier), None, None).await.unwrap().0;
        DaughterAppraiser::authorized(
            &daughter_trust(stand),
            &self.release,
            &self.manifest,
            &k3,
            &snp,
            stand.now(),
        )
        .expect("the K3-admitted daughter release")
    }
}

/// The customer client's TLS to a daughter of the hosting route (Interfaces §4.2), validated for
/// the daughter's Origin under the route's test CA.
struct Daughter(Option<Arc<Vpsbg>>);
#[async_trait::async_trait]
impl sandbox_client::connection::Connector for Daughter {
    async fn open(
        &self,
        origin: &sandbox_records::canon::Origin,
    ) -> sandbox_client::Result<Box<dyn sandbox_client::connection::Exchange>> {
        let exchange = match &self.0 {
            Some(vpsbg) => vpsbg.open(origin).await,
            None => None,
        };
        let none = || sandbox_client::Error::Transport("no daughter at the origin".into());
        Ok(Box::new(exchange.ok_or_else(none)?))
    }
}

/// B's original inference call has its own handle so the trade must observe it
/// before any destructive provider faults. The two rentals have a separate worker.
async fn buyer_b_first(stand: Arc<Stand>, miner: Arc<Miner>, sign: [u8; 32], chain: Arc<Link>) {
    let order = priority::OrderGate::recording();
    let (buyer, _) = stand
        .buyer_with_order_gate(CUSTOMER_B, "buyer-b", Some(order.clone()))
        .await;
    candidate(&buyer, sign).await;
    let reply = ask(&buyer, call("buyer B")).await;
    let Reply::Stream(mut first, rest) = reply else {
        panic!("MK-10.R01 INCONCLUSIVE: B's original first call: {reply:?}");
    };
    assert!(!first.is_empty());
    let deal = buyer
        .deal("buyer B", MODEL)
        .expect("MK-10.R01 FAIL_PRODUCT: B's original successful session lost its deal");
    assert_eq!(deal.deal.miner, sign);
    let original = priority::ReceivedReceipt::from_response(&miner, &rest, "MK-10 B first call");
    first.extend_from_slice(&rest.bytes().await.unwrap());
    assert!(
        first.ends_with(b"data: [DONE]\n\n"),
        "MK-10.R01 FAIL_PRODUCT: incomplete B first stream"
    );
    assert_eq!(buyer::terminal_error(&first), None);
    priority::join_full_first(&stand, &chain, &order, &deal, CUSTOMER_B, sign, original).await;
    assert_eq!(closed(&buyer, &deal, 1).await, [1, 200, 812, 500, 0, 1812]);
    stand
        .received(
            stand.wallet("developer").0,
            deal.deal.stream,
            &[
                stand.handover_return(stand.offer(sign).await.slot_backing),
                1812,
            ],
        )
        .await;
}

async fn sandbox_rentals(
    stand: Arc<Stand>,
    world: Arc<SandboxWorld>,
    overlap: Option<Arc<priority::RentalGate>>,
    seller: Option<Arc<SellerClient>>,
) {
    let proofs = Arc::new(StandProofs::new(stand.endpoint.clone()).unwrap());
    let vpsbg = world.vpsbg();
    let link = CustomerLink::new(&stand, proofs.clone(), overlap.clone());
    let customer = link.pubkey;
    let client = sandbox_client::sandbox::Client {
        chain: link,
        release: world.release,
        connector: Arc::new(Daughter(Some(vpsbg.clone()))),
        trust: BTreeMap::from([("snp".to_owned(), daughter_trust(&stand))]),
        nitro_verifier_wasms: vec![nitro_verifier_wasm(&stand)],
        manifests: vec![world.manifest.clone()],
        proved: Default::default(),
    };
    // Two independent paid orders, one after the other; the seller's one slot takes the
    // second only after it released and cleaned up the first.
    let mut previous = None;
    for round in 1..=2 {
        if let Some(gate) = &overlap {
            gate.start_round(round);
        }
        let access = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let mut nonce = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        let request = sandbox_client::order::Request {
            customer_pubkey: customer,
            access_key: access.verifying_key().to_bytes(),
            profile: world.profile,
            minutes: 60,
            price_per_minute: SANDBOX_PRICE,
            native_fees: 1_000_000_000,
            features: Default::default(),
            // The one seller the order selects: the developer's seller program.
            seller_wallet: stand.wallet("developer").0,
            inference: None,
            nonce,
        };
        let mut sandbox = client.create(&request, &access).await.unwrap();
        let order = sandbox.order.clone();
        let rent = 60 * SANDBOX_PRICE;
        assert_eq!(order.rent, rent);
        stand
            .received(request.seller_wallet, order.address, &[rent])
            .await;
        assert_ne!(previous, Some(order.address));
        previous = Some(order.address);
        let endpoint = sandbox.selected.delivery.manifest.endpoint;
        // GOSH Sandbox §1: the seller disables new rentals through the SDK while this paid
        // rental runs; the rental keeps its committed interval and terms and its workload runs.
        let disabled = seller
            .as_ref()
            .filter(|_| round == 1)
            .map(|sdk| (sdk, world.config(false)));
        if let Some((sdk, disabled)) = &disabled {
            assert_eq!(sdk.configure_sandboxes(*disabled).await, Ok(*disabled));
        }
        if let Some(gate) = &overlap {
            if round == 1 {
                gate.delivered(&order.address).await;
            } else {
                gate.observed(3, "verified Sandbox connected", &order.address);
            }
        }
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let outcome = sandbox
            .run(
                None,
                "printf sandbox-workload",
                &BTreeMap::new(),
                None,
                &mut sandbox_client::envd::Output {
                    stdout: &mut |b| {
                        stdout.extend_from_slice(b);
                        if round == 1 && !b.is_empty() {
                            if let Some(gate) = &overlap {
                                gate.workload();
                            }
                        }
                    },
                    stderr: &mut |b| stderr.extend_from_slice(b),
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(
                outcome,
                sandbox_client::envd::Outcome::Finished { exit_code: 0, .. }
            ),
            "{outcome:?}"
        );
        assert_eq!(stdout, b"sandbox-workload");
        if let Some((sdk, _)) = &disabled {
            let rental = sdk
                .sandboxes()
                .into_iter()
                .find(|r| r.order == order.address);
            let rental = rental.expect("the SDK reads the delivered rental");
            assert_eq!((rental.rent, rental.closed), (order.rent, None));
            assert!(rental
                .starts_at
                .zip(rental.ends_at)
                .is_some_and(|(start, end)| end > start));
            let enabled = world.config(true);
            assert_eq!(sdk.configure_sandboxes(enabled).await, Ok(enabled));
            println!("SDK sandbox disable keeps the paid rental");
        }
        if let Some(gate) = &overlap {
            gate.observed(4, "workload stdout", &order.address);
        }
        drop(sandbox);

        // §5, Extensions X2: the customer closes the lease; the order closes it as delivered,
        // keeps the delivered full-term rent and returns the customer's actual residual to the
        // customer wallet, both in the stand's events.
        let closed = client.kill(&order).await.unwrap();
        assert!(closed.delivered);
        assert!(closed.refund <= order.principal - order.rent);
        let (rows, _) = proofs
            .proved(Some(&order.address), None, None)
            .await
            .unwrap();
        let close = rows
            .iter()
            .find_map(|(event, _)| tee_seller::sandbox::lease_closed(event, &order.address))
            .expect("tee.sandbox.lease_closed");
        assert_eq!(close, closed);
        let (wallet, _) = stand.wallet(CUSTOMER_B);
        stand.read().await;
        if closed.refund > 0 {
            let refund = amounts(&[closed.refund]).remove(0);
            assert!(received(&stand.seen.lock().unwrap(), wallet, order.address).contains(&refund));
        }
        if let Some(gate) = &overlap {
            gate.observed(5, "native close and refund", &order.address);
        }
        // The seller's one slot is released only after the hosting route removes this daughter.
        // This is the stand test's diagnostic deadline, independent of the order's native outcome.
        tokio::time::timeout(Duration::from_secs(240), async {
            while vpsbg.count() != 0 {
                stand.read().await;
            }
        })
        .await
        .expect("closed order's daughter was released");
        assert!(vpsbg.open(&endpoint).await.is_none());
        if let Some(gate) = &overlap {
            gate.observed(6, "daughter teardown and slot release", &order.address);
        }
        println!(
            "buyer B order {round}: sandbox delivered, workload ran, lease closed and released, refund {}",
            closed.refund
        );
    }
}

/// A miner and its seller program.
struct Program {
    /// The stand identity of its seller wallet.
    role: &'static str,
    side: MinerSide,
    models: &'static [&'static str],
    clock: Arc<fixture::FakeClock>,
    chain: Arc<Link>,
    address: String,
    /// P2: the operator's `config` and the number of its last secret request (T §9.4).
    config: Value,
    seq: u64,
    task: JoinHandle<TcpListener>,
    /// The seller SDK client that set this program up, which then owns its `config`.
    sdk: Option<Arc<SellerClient>>,
}
impl Program {
    /// A new miner and its seller program, of the seller wallet of `developer`.
    async fn start(stand: &Stand, models: &'static [&'static str]) -> Self {
        Self::of(stand, "developer", models).await
    }

    /// A new miner and its seller program, of the seller wallet of the stand identity `role`.
    async fn of(stand: &Stand, role: &'static str, models: &'static [&'static str]) -> Self {
        let side = MinerSide::start(8000, models.contains(&SECOND)).await;
        Self::begin(stand, role, side, models, listen().await, None).await
    }

    /// P17, P1: the seller program starts again with the new keys of its miner, which started fresh.
    async fn again(mut self, stand: &Stand) -> Self {
        let served = tokio::time::timeout(Duration::from_secs(240), self.task).await;
        self.side.read_status().await;
        Self::begin(
            stand,
            self.role,
            self.side,
            self.models,
            served.unwrap().unwrap(),
            None,
        )
        .await
    }

    async fn begin(
        stand: &Stand,
        role: &'static str,
        mut side: MinerSide,
        models: &'static [&'static str],
        listener: TcpListener,
        settings: Option<Value>,
    ) -> Self {
        let verifier = stand.shared("tee_verifier_snp");
        let (seller_wallet, seller_key) = stand.wallet(role);

        let sign = side.sign();
        bind(stand, &side, seller_wallet).await;

        // V4: anyone prepares the collateral of the miner's platform.
        let evidence = side.attest([0x11; 32]).await;
        let collateral = serde_json::to_value(synthetic_snp::current_collateral()).unwrap();
        let preparation = json!({"evidence":evidence,"collateral":collateral}).to_string();
        stand.read().await;
        let before = stand.seen.lock().unwrap().len();
        stand
            .send(
                "user",
                &verifier,
                "tee.prepare_collateral",
                preparation.as_bytes(),
                tee_market_api::VERIFIER_PREPARE_VALUE,
            )
            .await;
        // V4, P2: the key is the one of the verifier contract's `tee.collateral`, under the policy in
        // force at its block time.
        let (user, _) = stand.wallet("user");
        let entry = |events: &[Event]| {
            events[before..]
                .iter()
                .find(|e| {
                    e.source == verifier
                        && e.name == "tee.collateral"
                        && e.data["caller"] == hex::encode(user)
                })
                .map(|e| e.data["cache_key"].clone())
        };
        let cache_key = stand.wait("tee.collateral", entry).await;

        // P1: the seller program starts; its wallet, its `config` and the credentials of the providers
        // come from the operator.
        let address = listener.local_addr().unwrap().to_string();
        let prices = |model: &&str| {
            (
                model.to_string(),
                json!({(profile_of(model)):{"prices":stand.record["prices"],"deals":10_000,"context_length":4096}}),
            )
        };
        let settings =
            settings.unwrap_or_else(|| Value::Object(models.iter().map(prices).collect()));
        let config = json!({"address":address,"cache_key":cache_key,
            "models":settings});
        let profiles: Value = serde_json::from_slice(&side.profiles).unwrap();
        let mut seq = 0;
        for profile in profiles["profiles"].as_object().unwrap().keys() {
            seq += 1;
            side.secret(seq, "provider_credential", profile, b"LOCAL_BENCH_KEY")
                .await;
        }
        seq += 2;
        side.secret(seq - 1, "tool_data", "seller/wallet", &seller_key)
            .await;
        let body = serde_json::to_vec(&config).unwrap();
        side.secret(seq, "tool_data", "seller/config", &body).await;
        let (clock, chain, task) = Self::run(stand, role, &side, listener).await;
        if let Some(mode) = stand.record["priority_scenario"].as_str() {
            side.read_status().await;
            println!(
                "{} seller bootstrap: wallet={}, owner_bound={}, submitted_config_seq={seq}, observed_capacity={}, native_clock_ms={}, guest_clock_ms={}",
                priority::case_id(mode),
                hex::encode(seller_wallet),
                !side.status["owner_binding"].is_null(),
                side.status["sale_capacity"],
                stand.now() * 1000,
                clock.now_ms()
            );
        }

        // P4, V5, W3: the seller program registers the miner.
        let challenge = |data: &Value| data["caller"] == hex::encode(seller_wallet);
        stand.event(verifier, "tee.challenge", challenge).await;
        let passed = |data: &Value| challenge(data) && data["code"] == 0;
        stand.event(verifier, "tee.verify.result", passed).await;
        let of_miner = |data: &Value| data["miner_pubkey"] == hex::encode(sign);
        stand.event(verifier, "tee.verified", of_miner).await;
        stand
            .event(seller_wallet, "tee.registration", of_miner)
            .await;
        Self {
            role,
            side,
            models,
            clock,
            chain,
            address,
            config,
            seq,
            task,
            sdk: None,
        }
    }

    /// The application path: a new miner and its seller program, connected, bound, granted its
    /// providers and selling each of `models` through the public seller SDK; the SDK's client
    /// prepares the collateral through the seller wallet (P2, V4) and the program registers.
    /// Buyers reach it at TCP 8701 of the machine's address (P2, T §14 step 1).
    async fn sell(stand: &Stand, role: &'static str, models: &'static [&'static str]) -> Self {
        let (seller_wallet, _) = stand.wallet(role);
        let verifier = stand.shared("tee_verifier_snp");
        let side = MinerSide::start(8000, models.contains(&SECOND)).await;
        let listener = super::seller_e2e::listen_at(8701).await;
        let address = listener.local_addr().unwrap();
        let sign = side.sign();
        // P1, P2: the seller program's start waits for the wallet that the SDK's connection
        // installs, and that connection waits for the body the start sends, so both run at once.
        let ((clock, chain, task), sdk) = tokio::join!(
            Self::run(stand, role, &side, listener),
            connect_as(
                stand,
                role,
                &side,
                &side.owner,
                Some(address.ip()),
                json!({}),
                None
            )
        );
        let (sdk, _) = sdk.unwrap();
        let profiles: Value = serde_json::from_slice(&side.profiles).unwrap();
        for profile in profiles["profiles"].as_object().unwrap().keys() {
            let key = zeroize::Zeroizing::new("LOCAL_BENCH_KEY".to_owned());
            sdk.set_provider(profile, Some(key)).await.unwrap();
        }
        let prices: [u64; 3] = serde_json::from_value(stand.record["prices"].clone()).unwrap();
        for model in models {
            sdk.sell(SellOptions {
                model: model.to_string(),
                endpoint: profile_of(model).to_owned(),
                prices,
                slots: 10_000,
                context_length: Some(4096),
            })
            .await
            .unwrap();
        }
        // P4, V5, W3: the seller program registers the miner with the SDK's collateral input.
        let of_miner = |data: &Value| data["miner_pubkey"] == hex::encode(sign);
        stand.event(verifier, "tee.verified", of_miner).await;
        stand
            .event(seller_wallet, "tee.registration", of_miner)
            .await;
        Self {
            role,
            side,
            models,
            clock,
            chain,
            address: address.to_string(),
            config: Value::Null,
            seq: 0,
            task,
            sdk: Some(Arc::new(sdk)),
        }
    }

    /// P2: a new `config`, with one field changed.
    async fn configure(&mut self, field: &str, value: Value) {
        assert!(
            self.sdk.is_none(),
            "the seller SDK owns this program's config"
        );
        self.seq += 1;
        self.config[field] = value;
        let config = serde_json::to_vec(&self.config).unwrap();
        self.side
            .secret(self.seq, "tool_data", "seller/config", &config)
            .await;
    }

    /// The same seller program again, with the state that its miner kept (P3).
    async fn restart(&mut self, stand: &Stand) {
        self.task.abort();
        assert!((&mut self.task).await.unwrap_err().is_cancelled());
        let listener = TcpListener::bind(&self.address).await.unwrap();
        (self.clock, self.chain, self.task) =
            Self::run(stand, self.role, &self.side, listener).await;
    }

    /// Waits until the program has read the chain's time `time`.
    async fn reads(&self, time: u64) {
        reads(&self.clock, time).await;
    }

    /// Waits until the program tried to send a message of this method that the stand did not take.
    async fn tried(&self, method: &str) {
        let tried = async {
            while !self
                .chain
                .refused
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == method)
            {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        let within = Duration::from_secs(240);
        tokio::time::timeout(within, tried).await.unwrap();
    }

    async fn run(
        stand: &Stand,
        role: &str,
        side: &MinerSide,
        listener: TcpListener,
    ) -> (Arc<fixture::FakeClock>, Arc<Link>, JoinHandle<TcpListener>) {
        let (seller_wallet, _) = stand.wallet(role);
        let BookCode { gosh, packages, .. } = stand.book_code();
        let seller = |tls_spki_sha256, wallet, miner| {
            Seller::new(
                Identities {
                    wallet,
                    wallet_address: seller_wallet,
                    miner,
                    tls_spki_sha256,
                    parameters: stand.shared("parameters"),
                    verifier: stand.shared("tee_verifier_snp"),
                    book: Arc::new(move |hash: &[u8; 32]| {
                        Some(k1::book_of_hash(&packages, &gosh, hash))
                    }),
                    releases: stand.shared("code_store"),
                    platform: "snp".into(),
                },
                stand.fees(),
            )
        };
        let chain = StandChain::new(stand.endpoint.clone(), seller_wallet).unwrap();
        let chain = Arc::new(Link {
            stand: chain.with_books(stand.book_code()),
            calls: stand.calls.clone(),
            down: false.into(),
            refused: Mutex::default(),
            behind: false.into(),
            reads: Default::default(),
            ran: stand.ran.clone(),
            role: role.to_owned(),
            observations: Default::default(),
            sells: Mutex::default(),
            books: BTreeMap::new(),
            canonical_book: stand.book(),
            book_funding: stand.fee("start_book"),
            book_trace: stand.book_trace.clone(),
            operator: Some((
                reqwest::Client::builder().no_proxy().build().unwrap(),
                side.operator.clone(),
            )),
        });
        let clock = Arc::new(fixture::FakeClock::default());
        let runtime = Runtime::start(side.socket.clone(), chain.clone(), seller, clock.clone())
            .await
            .unwrap();
        if stand.record["priority_scenario"].is_string() || stand.sandbox.lock().unwrap().is_some()
        {
            chain.observations.start();
        }
        let world = stand.sandbox.lock().unwrap().clone();
        let task = match world.filter(|_| role == "developer") {
            // GOSH Sandbox §§1-5: the same seller program also runs its Sandbox run.
            Some(world) => {
                // Interfaces §3: the approved NetworkRelease release input of the parent.
                let _ = side.network_release.set(world.release);
                side.miner.set_network_release(world.release);
                let proofs = StandProofs::new(stand.endpoint.clone()).unwrap();
                let appraiser = world.appraiser(stand, &proofs).await;
                let (_, seller_key) = stand.wallet(role);
                // GOSH Sandbox §1: the run applies its service's committed configuration.
                let lifecycle = Lifecycle::new(Inputs {
                    release: world.release,
                    manifest: DaughterManifest::from_canonical(&world.manifest).unwrap(),
                    seller_wallet,
                    seller_pubkey: seller_key,
                    parent_addresses: Vec::new(),
                    // The stand's wallet Init FUEL, its account Init fee and the Boosts deploy.
                    wallet_init_funding: 1_000
                        + tee_seller::network::ACCOUNT_INIT_FEE_SHELLS
                        + tee_market_api::WALLET_BOOSTS_FUNDING,
                    storage: STORAGE,
                });
                let market = StandSandboxMarket {
                    proofs,
                    release: world.release,
                    runtime: runtime.clone(),
                    signer: StandSandboxMarket::signer(side.socket.clone()).unwrap(),
                    nitro_verifier_wasms: vec![nitro_verifier_wasm(stand)],
                    clock: clock.clone(),
                    block: BLOCK,
                };
                let market = Arc::new(market);
                let route = world.hosting.as_ref().expect("the module runs");
                let hosting = Arc::new(route.route(&world, market.clone()));
                let run = SandboxRun {
                    lifecycle,
                    market,
                    hosting,
                    appraiser: Arc::new(appraiser),
                };
                tokio::spawn(async move {
                    runtime
                        .serve_with_sandbox(listener, std::future::ready(run))
                        .await
                        .unwrap()
                })
            }
            None => tokio::spawn(async move { runtime.serve(listener).await.unwrap() }),
        };
        (clock, chain, task)
    }
}

/// Prints the wall time of the steps of the buyer client's calls from its marks since `since`,
/// from the first one that starts with `from`, and the blocks of the stand up to the last handover
/// that the buyer client read. These times are of the local stand, not of a network.
fn timing(stand: &Stand, buyer: &Buyer, since: usize, from: &str, title: &str) {
    let marks = buyer.marks.lock().unwrap()[since..].to_vec();
    let Some(first) = marks.iter().position(|(_, what)| what.starts_with(from)) else {
        println!("timing {title}: no mark {from}");
        return;
    };
    let start = marks[first].0;
    let after = |time: Instant| (time - start).as_secs_f64();
    let steps: Vec<_> = marks[first..]
        .iter()
        .map(|(time, what)| format!("{what} {:.2} s", after(*time)))
        .collect();
    println!("timing {title}: {}", steps.join(", "));
    let handover = marks.iter().rev().find(|(_, what)| what == "handover");
    let end = handover.map_or(start, |(time, _)| *time);
    let ran = stand.ran.lock().unwrap();
    let blocks: Vec<_> = ran
        .iter()
        .filter(|(_, ended, _)| (start..=end).contains(ended))
        .map(|(began, ended, what)| {
            let took = (*ended - *began).as_secs_f64();
            format!("{what} ended {:.2} s, ran {took:.2} s", after(*ended))
        })
        .collect();
    let count = blocks.len();
    println!(
        "timing {title}: {count} stand blocks to the handover: {}",
        blocks.join("; ")
    );
}

/// Scenario 4.2: the miner, bound to the seller wallet by its owner.
async fn bind(stand: &Stand, side: &MinerSide, seller_wallet: [u8; 64]) {
    let gosh: [u8; 32] = account(stand.gosh())[..32].try_into().unwrap();
    let mut binding = json!({"v":1,"network":hex::encode(gosh),
        "owner_contract":{"dapp_id":hex::encode(&seller_wallet[..32]),
            "account_id":hex::encode(&seller_wallet[32..])},
        "owner_pubkey":hex::encode(side.owner.verifying_key().to_bytes()),
        "miner_pubkey":hex::encode(side.sign()),"nonce":side.status["bootstrap_nonce"]});
    owner_binding::resign(&side.owner, &mut binding);
    side.bind(&binding).await;
}

/// Waits until the seller program with this guest clock has read the chain's time `time` (P13).
async fn reads(clock: &fixture::FakeClock, time: u64) {
    let read = async {
        while clock.now_ms() / 1000 < time {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let within = Duration::from_secs(240);
    tokio::time::timeout(within, read).await.unwrap();
}

/// Scenario 4.3, P7, K1, K2, B13: the seller program deploys the book of each of its models with
/// its wallet's money and key; a book that already exists gets no funding from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_seller_program_has_the_books_of_its_models() {
    let stand = Stand::open();
    let program = Program::start(&stand, &[MODEL, SECOND]).await;
    let sign = program.side.sign();
    let (seller_wallet, _) = stand.wallet("developer");
    // P7, K2: the fixed Book startup funding, including its initial native charges.
    let funding = StandChain::new(stand.endpoint.clone(), seller_wallet).unwrap();
    let funding = funding.book_init_funding().await.unwrap().to_string();
    for model in [MODEL, SECOND] {
        let book = stand.book_of(model);
        let to_book = |e: &&Event| {
            e.source == seller_wallet
                && e.name == "tee.wallet.sent"
                && e.data["to"] == hex::encode(book)
        };
        // P7: the offer messages of P8 (`withdraw`, `sell`) may reach a book deployed earlier,
        // a message with the value of the book's funding never.
        let funding_to = |e: &&Event| to_book(e) && e.data["value"] == funding;
        if model == SECOND {
            let seen = stand.seen.lock().unwrap();
            assert_eq!(seen.iter().filter(funding_to).count(), 0);
        }
        let of_model = |data: &Value| data["model_hash"] == hex::encode(Sha256::digest(model));
        if model == MODEL && stand.record["priority_setup"].is_string() {
            stand
                .wait("P7 original Book funding", |events| {
                    events.iter().find(funding_to).cloned()
                })
                .await;
        }
        let created = stand.event(book, "tee.book.created", of_model).await;
        // P7: before the deploy of a book that does not exist, one message of the seller wallet
        // funds its address with exactly the fixed startup funding. A book deployed earlier
        // emitted `tee.book.created` at its own deploy, so the seller program sends it nothing.
        let events = stand.seen.lock().unwrap().clone();
        let funded: Vec<_> = if model == SECOND {
            events.iter().filter(funding_to).collect()
        } else {
            events
                .iter()
                .take_while(|e| e.id != created.id)
                .filter(to_book)
                .collect()
        };
        if model == SECOND {
            assert!(funded.is_empty());
        } else {
            assert_eq!(funded.len(), 1);
            assert_eq!(funded[0].data["value"], funding);
        }
        let of_miner = |data: &Value| data["miner_pubkey"] == hex::encode(sign);
        if model == MODEL && stand.record["priority_setup"].is_string() {
            // The canonical first offer has positive backing. Wait for its
            // original W1 before starting the separate receiver observation.
            stand
                .wait(
                    "P8 first funded sell submitted to the canonical Book",
                    |events| {
                        events
                            .iter()
                            .skip_while(|e| e.id != created.id)
                            .filter(to_book)
                            .find(|e| {
                                e.data["value"]
                                    .as_str()
                                    .and_then(|v| v.parse::<u128>().ok())
                                    .is_some_and(|v| v > tee_market_api::BOOK_FEE)
                            })
                            .cloned()
                    },
                )
                .await;
        }
        stand.event(book, "tee.offer.stored", of_miner).await;
    }
    program.task.abort();
    println!("step 7");
}

/// Scenarios 4.4 and 4.6, B5, B14, C2, C6, K1: the money of an order whose deploy failed comes
/// back. The deploy fails because the code of the stream contract is not published yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_money_of_an_order_whose_deploy_failed_comes_back() {
    use tee_market_api::{status, Address, Decode, ReclaimArgs};

    let stand = Arc::new(Stand::open());
    let program = Program::start(&stand, &[MODEL]).await;
    let book = stand.book();
    let (seller_wallet, _) = stand.wallet("developer");
    let (buyer_wallet, _) = stand.wallet(BUYER);
    // K1: the buyer client deploys its wallet before the wallet's first use.
    let (buyer, _) = stand.buyer().await;
    buyer.deploy().await;
    let offer = candidate(&buyer, program.side.sign()).await;
    let values = stand.values().await;
    let deal_money = stand.deal_money(&offer, &values);
    // C2, C4: the deploy of the one seller's deal fails, so no seller answers the call.
    let reply = ask(&buyer, call("a failed deploy")).await;
    assert!(matches!(reply, Reply::Nothing), "{reply:?}");
    let terms = seen(&buyer, "the deal", |view| ordered(view, book, buyer_wallet)).await;
    assert_eq!(terms[384..400], deal_money.to_be_bytes());
    let stream = json!(hex::encode(&terms[..64]));
    let of = |data: &Value| data["stream"] == stream;
    let failed = event(&buyer, book, "tee.stream.failed", of).await;
    let amount: u128 = failed["amount"].as_str().unwrap().parse().unwrap();
    // C2, B14: the buyer client reclaims the money of the deal that was not created.
    event(&buyer, book, "tee.stream.reclaimed", of).await;
    let body = stand.reclaim.lock().unwrap().take().expect("B14 reclaim");
    let original = ReclaimArgs::from_bytes(&body).unwrap();
    assert_eq!(original.counter, buyer::number(&terms, 376));
    assert_eq!(original.terms.seller.wallet.0, seller_wallet);
    assert_eq!(original.terms.buyer_wallet.0, buyer_wallet);
    assert_eq!(original.terms.deal_money, deal_money);
    let stream_package = bytes(&stand.record["packages"], "stream");
    assert_eq!(
        tee_market_api::k1::stream(
            &Address(book),
            &stream_package,
            original.counter,
            &original.terms
        )
        .0,
        terms[..64],
    );
    let backing = stand.deal_network(&values[1]);
    assert_eq!(original.terms.handover_backing, backing);
    assert!(amount >= deal_money + stand.kept(&values[1]) && amount < deal_money + backing);

    // B14: ordinary native receives allocate the actual return to the seller first.
    let seller = amount.min(backing);
    for (wallet, gross) in [(seller_wallet, seller), (buyer_wallet, amount - seller)] {
        let route = if wallet[..32] == book[..32] {
            0
        } else {
            stand.fee("payout")
        };
        let shells = gross - route;
        let shells = json!(amounts(&[shells])[0]);
        let paid = |data: &Value| data["from"] == hex::encode(book) && data["amounts"] == shells;
        event(&buyer, wallet, "tee.received", paid).await;
    }
    // B14: submitting the same opening again is closed.
    let fee = tee_market_api::BOOK_FEE;
    // G11: the wallet's `tee.call.failed` names the refused send by its W1 ingress nonce.
    let buyer::Sent::Unknown(Some(nonce)) =
        buyer.wallet.send(book, "market.reclaim", body, fee).await
    else {
        panic!("the second reclaim was not sent");
    };
    let closed = |data: &Value| {
        data["status"] == status::CLOSED
            && data["nonce"] == nonce
            && data["to"] == hex::encode(book)
    };
    event(&buyer, buyer_wallet, "tee.call.failed", closed).await;
    program.task.abort();
    println!("step 20");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_market_from_the_seller_to_the_buyer() {
    let stand = Arc::new(Stand::open());
    if let Some(case) = stand.record["priority_scenario"].as_str() {
        let case = case.to_owned();
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(priority::run(stand, &case))
        })
        .await
        .unwrap();
        return;
    }
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    stand.read().await;
    let sells = stand.sent(stand.book(), "market.sell");
    // GOSH Sandbox: the same seller program also serves buyer B's sandbox.
    let world = Arc::new(SandboxWorld::new(&stand).await);
    *stand.sandbox.lock().unwrap() = Some(world.clone());
    // The application path: the seller SDK sets up the seller program and sells the model.
    let Program {
        mut side,
        clock,
        address,
        task: program,
        chain: trade_chain,
        sdk,
        ..
    } = Program::sell(&stand, "developer", &[MODEL]).await;
    let sdk = sdk.unwrap();
    // GOSH Sandbox §1: the seller enables rentals through the SDK; its running seller program
    // applies the committed service configuration.
    assert_eq!(
        sdk.configure_sandboxes(world.config(true)).await,
        Ok(world.config(true))
    );
    println!("SDK sandbox enable");
    let sign = side.sign();
    let first_order = priority::OrderGate::recording();
    // C0: buyer A's application calls go through the public buyer SDK over the stand's native
    // transport; the diagnostics read the buyer client behind it.
    let app = Arc::new(
        stand
            .client_with_order_gate(BUYER, "buyer", Some(first_order.clone()))
            .await,
    );
    let buyer = app.buyer().clone();
    // Buyer B runs concurrently with buyer A, against the same seller program.
    let buyer_b = tokio::spawn(buyer_b_first(
        stand.clone(),
        side.miner.clone(),
        sign,
        trade_chain.clone(),
    ));
    let rentals = tokio::spawn(sandbox_rentals(
        stand.clone(),
        world,
        None,
        Some(sdk.clone()),
    ));

    // P8, B2, G10: the seller program withdraws what an earlier start left, then offers, and no
    // `sell` goes out before the registration of its miner (P4). C1: the buyer client accepts the
    // offer.
    let book = stand.book();
    let (seller_wallet, _) = stand.wallet("developer");
    let (buyer_wallet, _) = stand.wallet(BUYER);
    let offer = candidate(&buyer, sign).await;
    assert_eq!(json!(offer.prices), stand.record["prices"]);
    stand.read().await;
    let events = stand.seen.lock().unwrap().clone();
    let registered = |e: &Event| {
        e.source == seller_wallet
            && e.name == "tee.registration"
            && e.data["miner_pubkey"] == hex::encode(sign)
    };
    let at = events.iter().position(registered).unwrap();
    assert_eq!(stand.sent_in(&events[..at], book, "market.sell"), sells);
    println!("step 8");

    // C2, C3: the first call of the session orders a deal, checks it and sends its first request.
    // B5: besides what C2 checks, the deal has the market's values and the deal money.
    let values = stand.values().await;
    let [_, market] = &values;
    let deal_money = stand.deal_money(&offer, &values);
    let session = "the market";
    let since = buyer.marks.lock().unwrap().len();
    // MK-10.R01 joins this first call to its miner receipt by the response's request id, which the
    // SDK keeps out of the application's answer, so it goes through the buyer client itself.
    let first_call = async {
        let reply = ask(&buyer, call(session)).await;
        let Reply::Stream(mut stream, rest) = reply else {
            return Err(format!(
                "MK-10.R01 INCONCLUSIVE: A's original first call: {reply:?}"
            ));
        };
        let original =
            priority::ReceivedReceipt::from_response(&side.miner, &rest, "MK-10 A first call");
        let end = rest.bytes().await.map_err(|error| {
            format!("MK-10.R01 INCONCLUSIVE: A's original stream read: {error}")
        })?;
        stream.extend_from_slice(&end);
        Ok((stream, original))
    };
    let (a_result, b_result) = tokio::join!(first_call, buyer_b);
    assert!(
        a_result.is_ok() && b_result.is_ok(),
        "MK-10.R01 original A={:?}, original B={b_result:?}",
        a_result.as_ref().err()
    );
    let (stream, original) = a_result.unwrap();
    let first = 1;
    timing(&stand, &buyer, since, "order", "session start");
    let deal = buyer.deal(session, MODEL).unwrap();
    priority::join_full_first(
        &stand,
        &trade_chain,
        &first_order,
        &deal,
        BUYER,
        sign,
        original,
    )
    .await;
    let terms = &deal.terms;
    let number = |at: usize| u64::from_be_bytes(terms[at..at + 8].try_into().unwrap());
    assert_eq!(terms[128..192], buyer_wallet);
    for (at, name) in [
        (352, "closing_s"),
        (360, "stream_idle_s"),
        (368, "commission_bp"),
    ] {
        assert_eq!(number(at), market[name].as_u64().unwrap(), "{name}");
    }
    assert_eq!(terms[384..400], deal_money.to_be_bytes());
    assert_eq!(buyer::provider(terms), Some(buyer::digest(&offer.provider)));
    let packed = json!(hex::encode(&terms[32..]));
    let created = |view: &View| {
        let deployed = view.newest(book, "tee.stream.deployed", |data| data["terms"] == packed);
        deployed.map(|_| ())
    };
    seen(&buyer, "the deal", created).await;
    // S1, G8: the first money of the stream contract, without `init_fee` and `callback_fee`.
    let funded = json!((deal_money - stand.fee("deploy")).to_string());
    let first_money = |data: &Value| data["amount"] == funded;
    event(&buyer, deal.deal.stream, "tee.stream.funded", first_money).await;
    println!("step 9");

    // C2, S9: the endpoint for this buyer, and the handover fee back.
    assert_eq!(*deal.at.lock().unwrap(), address);
    let handover_fee = stand.handover_return(offer.slot_backing);
    println!("step 10");

    // C3, C4, S3: request 1 and its payment, the G3 amount of 812 input and 500 output tokens.
    assert!(stream.ends_with(b"data: [DONE]\n\n"));
    assert_eq!(buyer::terminal_error(&stream), None);
    let paid = 812 + 2 * 500;
    assert_eq!(
        closed(&buyer, &deal, first).await,
        [1, 200, 812, 500, 0, paid]
    );
    let paid = u128::from(paid);
    let received = [handover_fee, paid];
    stand
        .received(seller_wallet, deal.deal.stream, &received)
        .await;
    println!("step 11");

    // C4, P14, C5: a busy seller. No other seller is left, so the application gets its answer, and
    // the buyer client sends its certificate to the chain as well.
    let slots = side.miner.slots.clone();
    let all = slots.available_permits() as u32;
    let busy = slots.acquire_many_owned(all).await.unwrap();
    let reply = sdk::ask(&app, call(session), None).await;
    let Ok(Answer::Json(429, error)) = reply else {
        panic!("not busy: {}", sdk::shown(&reply));
    };
    let n = deal.next() - 1;
    assert_eq!(deal.deal.refusal(n, &error).unwrap().status, 3);
    let of_deal = json!(hex::encode(deal.deal.stream));
    event(&buyer, buyer_wallet, "tee.wallet.sent", |data| {
        data["to"] == of_deal
    })
    .await;
    assert_eq!(closed(&buyer, &deal, n).await, [3, 429, 0, 0, 0, 0]);
    println!("step 12, busy");

    // P8, B3: no slot is left, so the offer and its money leave the book, and no `sell` goes out
    // while no slot is free; B4: it cannot be ordered.
    let returned = |events: &[Event]| {
        let at = events.iter().position(|e| deleted(&book, &offer, e))?;
        let of_book = |e: &&Event| {
            e.source == seller_wallet
                && e.name == "tee.received"
                && e.data["from"] == hex::encode(book)
        };
        events[at..].iter().find(of_book).cloned()
    };
    let returned = stand.wait("the money of the offer", returned).await;
    let sells = stand.sent(book, "market.sell");
    let returned: [u8; 20] = bytes(&returned.data, "amounts");
    let returned = u128::from_le_bytes(returned[4..].try_into().unwrap());
    assert_eq!((returned + stand.fee("payout")) % offer.slot_backing, 0);
    let fields = buyer::order(&offer, &Keys::fresh());
    buyer
        .wallet
        .send(
            book,
            "market.order",
            fields,
            deal_money + tee_market_api::BOOK_FEE,
        )
        .await;
    let no_offer = |data: &Value| data["status"] == 1301;
    event(&buyer, buyer_wallet, "tee.call.failed", no_offer).await;
    let time = stand.now() + 60;
    stand.forward(60).await;
    reads(&clock, time).await;
    stand.read().await;
    assert_eq!(stand.sent(book, "market.sell"), sells);
    drop(busy);
    println!("step 17");

    // P10, G8, C10: raise DEAL_AHEAD above the settled Stream's current coverage.
    let balance = buyer
        .wallet
        .balance(deal.deal.stream)
        .await
        .expect("C10 needs the SDK stand's confirmed native SHELL balance");
    let cost = stand.money(&offer, market).cost(None);
    let mut tuning = values[0].clone();
    tuning["deal_ahead"] = json!(u32::try_from(balance / cost + 1).unwrap());
    stand
        .relay(
            "parameters",
            "tee.params.set_tuning",
            &json!({"tuning": tuning}),
        )
        .await;
    let topped = |view: &View| {
        let of_deal = view.of_deal(book, deal.deal.stream);
        let mut funded = of_deal.filter(|e| e.name == "tee.stream.funded");
        Some(funded.nth(1)?.data["amount"].clone())
    };
    let more = seen(&buyer, "the money of `next`", topped).await;
    let more = more.as_str().unwrap().parse().unwrap();
    let next = |data: &Value| next_payment(data, book, more);
    event(&buyer, buyer_wallet, "tee.wallet.sent", next).await;
    stand
        .relay(
            "parameters",
            "tee.params.set_tuning",
            &json!({"tuning": values[0]}),
        )
        .await;
    let n = sdk::served(&app, session).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    // P8: the request found a free slot, so the offer is back.
    assert!(stand.offer(sign).await.signed_at > offer.signed_at);
    let received = [handover_fee, paid, paid];
    stand
        .received(seller_wallet, deal.deal.stream, &received)
        .await;
    println!("step 13");

    // P14: the seller program's own answers.
    let client = buyer::client(deal.deal.tls_spki_sha256);
    let at = deal.at.lock().unwrap().clone();
    let body = call(session);
    for (stream, code) in [
        ([0x99; 64], "unknown_deal"),
        (deal.deal.stream, "bad_signature"),
    ] {
        let stranger = Deal {
            stream,
            model: MODEL.into(),
            miner: sign,
            tls_spki_sha256: deal.deal.tls_spki_sha256,
            keys: Keys::fresh(),
        };
        // A number that the deal has not used, so its signature decides.
        let request = stranger.request(&client, &at, deal.next()).json(&body);
        buyer::own_answer(request.send().await.unwrap(), 401, code).await;
    }
    let used = deal.deal.request(&client, &at, first).json(&body);
    buyer::own_answer(used.send().await.unwrap(), 410, "closed").await;
    let mut large = call(session);
    large["max_tokens"] = json!(4097);
    sdk::own(sdk::ask(&app, large.clone(), None).await, 413, "too_large");
    // P13: no request while the guest clock cannot follow a later block; C4: no other seller is
    // left, so the application gets that answer.
    clock.fail.store(true, Ordering::SeqCst);
    stand.forward(30).await;
    let reply = loop {
        match sdk::ask(&app, large.clone(), None).await {
            Ok(Answer::Json(413, _)) => tokio::time::sleep(Duration::from_secs(1)).await,
            reply => break reply,
        }
    };
    sdk::own(reply, 503, "not_ready");
    clock.fail.store(false, Ordering::SeqCst);
    stand.forward(30).await;
    println!("step 14");

    // C6, S5, S2: the buyer closes the session while its request runs; the invoice of the request
    // comes in the closing time.
    let (n, mut rest) = sdk::streaming(&app, session).await;
    sdk::close(&app, session);
    event(&buyer, deal.deal.stream, "tee.stream.closing", |_| true).await;
    sdk::read(&mut rest).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    let received = [handover_fee, paid, paid, paid];
    stand
        .received(seller_wallet, deal.deal.stream, &received)
        .await;
    let invoiced = |view: &View| {
        let at = |of: &dyn Fn(&Event) -> bool| view.events.iter().position(of);
        let closing = |e: &Event| e.source == deal.deal.stream && e.name == "tee.stream.closing";
        let result = |e: &Event| {
            e.name == "tee.request.closed" && e.data["stream"] == of_deal && e.data["n"] == n
        };
        Some(at(&closing)? < at(&result)?)
    };
    assert!(seen(&buyer, "the invoice", invoiced).await);
    let fresh = deal.deal.request(&client, &at, deal.next()).json(&body);
    buyer::own_answer(fresh.send().await.unwrap(), 410, "closed").await;
    // S7: a closing deal takes no new money; it comes back, less the fee of that payment (G8).
    let stream = deal.deal.stream.to_vec();
    buyer
        .wallet
        .send(
            book,
            "market.next",
            stream,
            deal_money + tee_market_api::BOOK_FEE,
        )
        .await;
    let back = deal_money - stand.fee("payout");
    let refunded = json!(back.to_string());
    let refund = |data: &Value| data["amount"] == refunded;
    event(&buyer, deal.deal.stream, "tee.stream.refunded", refund).await;
    let back = json!(amounts(&[back])[0]);
    let returned = |data: &Value| data["from"] == of_deal && data["amounts"] == back;
    event(&buyer, buyer_wallet, "tee.received", returned).await;
    println!("step 15, closing");

    // P12, C5: a broken and a refused request of a deal with a seller whose provider failed.
    candidate(&buyer, sign).await;
    let failing = "the provider failed";
    let original = sdk::ask(&app, call(failing), None).await;
    let Ok(Answer::Stream(mut rest)) = original else {
        panic!(
            "TM-16.N02 INCONCLUSIVE: original broken-stream setup: {}",
            sdk::shown(&original)
        );
    };
    let mut stream = rest.chunk().await.unwrap().unwrap();
    let n = 1;
    let second = buyer.deal(failing, MODEL).unwrap();
    let before_invalidation = trade_chain.sells.lock().unwrap().len();
    side.stop_provider();
    stream.extend_from_slice(&sdk::read(&mut rest).await);
    let broken = buyer::terminal_error(&stream).unwrap();
    assert_eq!(second.deal.refusal(n, &broken).unwrap().status, 5);
    assert_eq!(closed(&buyer, &second, n).await, [5, 502, 0, 0, 0, 0]);
    sdk::close(&app, failing);
    event(&buyer, second.deal.stream, "tee.stream.closing", |_| true).await;
    println!("step 12");

    // P8, §2; T §10.9, §10.1: the failure probes the model again, so its offer leaves the book at
    // once; each status read of the seller program probes it again, and no `sell` goes out until
    // a probe passes once the provider is back.
    let withdrawn = |events: &[Event]| {
        let of_miner = |e: &&Event| {
            e.source == book
                && e.name == "tee.offer.stored"
                && e.data["miner_pubkey"] == hex::encode(sign)
        };
        let stored = Offer::stored(&events.iter().rev().find(of_miner)?.data)?;
        let gone = events.iter().any(|e| deleted(&book, &stored, e));
        gone.then_some(stored)
    };
    // T §9.1 is passive: these reads trigger no probe.
    let operator = (
        reqwest::Client::builder().no_proxy().build().unwrap(),
        side.operator.clone(),
    );
    // No `sell` reaches the Book from the qualifying failure until the provider is back (P8, §2;
    // T §10.9); then the fresh signed sell is joined to its submission and to the passive §9.1
    // representative taken before that submission was forwarded. That representative is not a
    // member of the failed group and already carries the metrics of its independently verified,
    // certified terminal receipt.
    let resale = async |side: &mut MinerSide,
                        withdrawn: &Offer,
                        failed: &[String],
                        before_invalidation: usize| {
        let cut = {
            let sells = trade_chain.sells.lock().unwrap();
            let during: Vec<_> = sells[before_invalidation..]
                .iter()
                .filter(|sell| sell.destination == book)
                .collect();
            assert!(
                during.is_empty(),
                "TM-17.N01 FAIL_PRODUCT: sell submissions during provider invalidation: {during:?}"
            );
            sells.len()
        };
        side.restart_provider(200).await;
        let fresh = stand
            .wait("fresh eligible signed sell after recovery", |events| {
                events
                    .iter()
                    .rev()
                    .filter(|e| e.source == book && e.name == "tee.offer.stored")
                    .filter_map(priority::open_offer)
                    .find(|new| {
                        new.seller_wallet == seller_wallet
                            && new.provider == withdrawn.provider
                            && new.miner_pubkey == sign
                            && new.signed_at > withdrawn.signed_at
                            && new.expires_at > stand.now()
                    })
            })
            .await;
        let resale = trade_chain.sells.lock().unwrap()[cut..]
            .iter()
            .find(|sell| {
                sell.destination == book
                    && sell.offer["provider"] == withdrawn.provider
                    && sell.signed_at == fresh.signed_at
            })
            .cloned()
            .expect("TM-17.P01 INCONCLUSIVE: no matching signed resale submission");
        let id = resale.probe["request_id"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "TM-17.P01 INCONCLUSIVE: no public probe representative when the resale was submitted: {}",
                    resale.probe
                )
            })
            .to_owned();
        assert!(
            !failed.contains(&id),
            "TM-17.P01 FAIL_PRODUCT: resale submitted while failed member {id} represented the pair"
        );
        let reply = side
            .seller_tool()
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .expect("TM-17.P01 INCONCLUSIVE: qualified member receipt unavailable");
        let receipt =
            verify_envelope(reply.json().await.unwrap(), sign, b"tee-miner/v1/receipt\0").1;
        let cert = request_certificate(&receipt["certificate"], sign);
        assert_eq!(receipt["request_id"], id);
        assert_eq!(
            (cert.status, cert.code, cert.context),
            (2, 200, [0; 32]),
            "TM-17.P01 FAIL_PRODUCT: resale represented by {id} without a passing probe certificate"
        );
        assert_eq!(cert.model_hash[..], Sha256::digest(MODEL)[..]);
        assert_eq!(
            receipt["certified"], true,
            "TM-17.P01 FAIL_PRODUCT: resale represented by uncertified {id}"
        );
        // T §9.1: ok=true only on complete group success; ok=false is no real group success.
        assert_eq!(
            resale.probe["ok"], true,
            "TM-17.P01 FAIL_PRODUCT: resale submitted without real group success: {}",
            resale.probe
        );
        // The certificate's tokens per second, through the same JSON text as the status.
        let speed = (cert.generation_ms > 0)
            .then(|| 1000.0 * f64::from(cert.output) / f64::from(cert.generation_ms));
        let speed: Value = serde_json::from_str(&json!(speed).to_string()).unwrap();
        assert!(
            resale.probe["first_token_ms"] == cert.first_token_ms
                && resale.probe["tokens_per_s"] == speed,
            "TM-17.P01 FAIL_PRODUCT: the representative at the resale submission, {}, lacks the terminal metrics of its certificate {cert:?}",
            resale.probe
        );
        println!(
            "TM-17.P01 resale nonce={} at={} after the terminal certified member {id}: {}",
            resale.nonce, fresh.signed_at, resale.probe
        );
    };
    let unsold = async |side: &mut MinerSide| {
        let sells = stand.sent(book, "market.sell");
        // The provider boundary counts each dispatch from here on; no buyer call runs in this
        // window. The seller program, not this test, triggers the recovery.
        let dispatched = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        *side.probe_send_observer.lock().unwrap() = Some({
            let dispatched = dispatched.clone();
            Arc::new(move || {
                dispatched.fetch_add(1, Ordering::SeqCst);
            })
        });
        let preceding = passive_probe(&operator).await["request_id"].clone();
        let probe = tokio::time::timeout(Duration::from_secs(240), async {
            loop {
                let probe = passive_probe(&operator).await;
                if probe["request_id"].is_string() && probe["request_id"] != preceding {
                    return probe;
                }
            }
        })
        .await
        .expect("TM-17.R01 INCONCLUSIVE: no replacement group from the actual seller program");
        let dispatches = dispatched.load(Ordering::SeqCst);
        *side.probe_send_observer.lock().unwrap() = None;
        let id = probe["request_id"].as_str().unwrap().to_owned();
        // T §10.7: the GET waits until the member's request finishes.
        let response = side
            .seller_tool()
            .get(format!("http://miner/v1/receipts/{id}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .expect("TM-17.R01 INCONCLUSIVE: replacement member receipt unavailable");
        let receipt = verify_envelope(
            response.json().await.unwrap(),
            sign,
            b"tee-miner/v1/receipt\0",
        )
        .1;
        assert_eq!(
            receipt["request_id"],
            id.as_str(),
            "TM-17.R01 FAIL_PRODUCT: receipt identity"
        );
        assert_eq!(
            request_certificate(&receipt["certificate"], sign).status,
            2,
            "TM-17.R01 FAIL_PRODUCT: invalid probe certificate {receipt}"
        );
        assert_eq!(
            receipt["certified"], false,
            "TM-17.R01 FAIL_PRODUCT: failed probe was certified"
        );
        assert_eq!(
            probe["ok"], false,
            "TM-17.R01 FAIL_PRODUCT: failed group represented as passing: {probe}"
        );
        // Again after the terminal receipt: a failed first member rules out group success.
        let after = passive_probe(&operator).await;
        if after["request_id"] != id.as_str() {
            panic!("TM-17.R01 INCONCLUSIVE: concurrent recovery changed the public representative: retained={id}, public={after}");
        }
        assert_eq!(
            after["ok"], false,
            "TM-17.R01 FAIL_PRODUCT: failed group represented as passing: {after}"
        );
        // A representative that differs from a preceding one started after the count began.
        // Without a preceding one, a pending group may have dispatched before it.
        if preceding.is_string() && dispatches == 0 {
            panic!(
                "TM-17.R01 INCONCLUSIVE: representative {id} without an observed provider dispatch"
            );
        }
        println!(
            "TM-17.R01 replacement representative={id}, preceding={preceding}, provider dispatches={dispatches}; other members and the exact group size are not public (OPEN)"
        );
        stand.read().await;
        assert_eq!(
            stand.sent(book, "market.sell"),
            sells,
            "TM-17.N01 FAIL_PRODUCT: sell while recovery is failed"
        );
        vec![id]
    };
    // The newest offer of the chain now, not of the stand's last read.
    stand.read().await;
    let live = stand.wait("the end of the offer", &withdrawn).await;
    let failed = unsold(&mut side).await;
    resale(&mut side, &live, &failed, before_invalidation).await;
    // Establish a separate eligible deal before testing the pre-content loss.
    // The broken request above already invalidated its own pair and offer.
    let pre_content = "the provider failed before content";
    candidate(&buyer, sign).await;
    let original = sdk::ask(&app, call(pre_content), None).await;
    let Ok(Answer::Stream(mut rest)) = original else {
        panic!(
            "TM-16.N01 INCONCLUSIVE: original eligible-session setup: {}",
            sdk::shown(&original)
        );
    };
    let first = sdk::read(&mut rest).await;
    assert!(first.ends_with(b"data: [DONE]\n\n"));
    assert_eq!(buyer::terminal_error(&first), None);
    let unreachable = buyer.deal(pre_content, MODEL).unwrap();
    assert_eq!(closed(&buyer, &unreachable, 1).await[..2], [1, 200]);
    priority::admission_view(
        &stand,
        &trade_chain,
        &clock,
        "TM-16.N01 eligible original call",
        unreachable.deal.stream,
        &unreachable.terms,
    )
    .await;
    let before_invalidation = trade_chain.sells.lock().unwrap().len();
    let before_connect = side.provider_connections.lock().unwrap().len();
    side.stop_provider();
    let reply = sdk::ask(&app, call(pre_content), None).await;
    let Ok(Answer::Json(502, refused)) = reply else {
        panic!(
            "TM-16.N01 INCONCLUSIVE: original unreachable-provider answer: {}",
            sdk::shown(&reply)
        );
    };
    let connects = side.provider_connections.lock().unwrap()[before_connect..].to_vec();
    assert!(connects.contains(&Some(std::io::ErrorKind::ConnectionRefused)),
        "TM-16.N01 INCONCLUSIVE: no actual provider connection refusal during original call: {connects:?}");
    let outcome = event(&buyer, book, "tee.request.closed", |data| {
        data["stream"] == hex::encode(unreachable.deal.stream)
            && data["n"].as_u64().is_some_and(|n| n != 1)
    })
    .await;
    let refused_n = outcome["n"].as_u64().unwrap();
    assert_eq!(
        unreachable
            .deal
            .refusal(refused_n, &refused)
            .unwrap()
            .status,
        4
    );
    assert_eq!(
        closed(&buyer, &unreachable, refused_n).await,
        [4, 502, 0, 0, 0, 0]
    );
    sdk::close(&app, pre_content);
    event(
        &buyer,
        unreachable.deal.stream,
        "tee.stream.closing",
        |_| true,
    )
    .await;
    stand.read().await;
    let live = stand.wait("the end of the offer", &withdrawn).await;
    let failed = unsold(&mut side).await;
    resale(&mut side, &live, &failed, before_invalidation).await;
    println!("step 12, the provider failed");

    // P8, §2; T §10.9: the provider's own `429` withdraws the offer in the same way until a probe
    // passes, while the deal goes on; C4: no other seller is left, so the application gets that
    // answer. It is the provider's answer (T §10.6, step 7), and its certificate reaches the chain
    // from the seller program (P12).
    let limiting = "the provider limited";
    let (limited, _) = sdk::step12_stream(&app, sign, limiting).await;
    assert_eq!(closed(&buyer, &limited, 1).await[..2], [1, 200]);
    priority::admission_view(
        &stand,
        &trade_chain,
        &clock,
        "Step 12 original 429",
        limited.deal.stream,
        &limited.terms,
    )
    .await;
    let before_invalidation = trade_chain.sells.lock().unwrap().len();
    side.restart_provider(429).await;
    let reply = sdk::ask(&app, call(limiting), None).await;
    let Ok(Answer::Json(429, refused)) = reply else {
        panic!(
            "Step 12 FAIL_PRODUCT: the provider's 429 is not the answer of the original call: {}",
            sdk::shown(&reply)
        );
    };
    let closure = event(&buyer, book, "tee.request.closed", |data| {
        data["stream"] == hex::encode(limited.deal.stream)
            && data["n"].as_u64().is_some_and(|n| n != 1)
    })
    .await;
    let n = closure["n"].as_u64().unwrap();
    assert_eq!(limited.deal.refusal(n, &refused).unwrap().status, 4);
    assert_eq!(closed(&buyer, &limited, n).await, [4, 429, 0, 0, 0, 0]);
    // The newest offer of the chain now, not of the stand's last read.
    stand.read().await;
    let live = stand.wait("the end of the offer", &withdrawn).await;
    let failed = unsold(&mut side).await;
    resale(&mut side, &live, &failed, before_invalidation).await;
    priority::admission_view(
        &stand,
        &trade_chain,
        &clock,
        "Step 12 recovered original deal",
        limited.deal.stream,
        &limited.terms,
    )
    .await;
    let (recovered, recovered_n) = sdk::step12_stream(&app, sign, limiting).await;
    assert!(Arc::ptr_eq(&recovered, &limited));
    assert!(
        recovered_n > n,
        "Step 12 FAIL_PRODUCT: recovered n={recovered_n}, refused n={n}"
    );
    assert_eq!(closed(&buyer, &limited, recovered_n).await[..2], [1, 200]);
    let closing = |view: &View| {
        let mut events = view.of_deal(book, limited.deal.stream);
        Some(events.any(|e| e.name == "tee.stream.closing"))
    };
    assert!(!buyer.wait(closing).await);
    sdk::close(&app, limiting);
    event(&buyer, limited.deal.stream, "tee.stream.closing", |_| true).await;
    println!("step 12, the provider limited");

    // Scenario 4.6, C4, C6: a second seller, the wallet of `user` with the machine that it ordered
    // (step 5), sells as well. Before the first token the provider of the session's seller answers
    // `429`, so the buyer client moves the session to the second seller at once and closes the
    // first deal; the first seller offers again once a probe passes (P8).
    let moving = "the move";
    let (first_deal, _) = sdk::step12_stream(&app, sign, moving).await;
    assert_eq!(closed(&buyer, &first_deal, 1).await[..2], [1, 200]);
    let mut second_seller = Program::of(&stand, "user", &[MODEL]).await;
    let (second_wallet, _) = stand.wallet("user");
    let other = second_seller.side.sign();
    candidate(&buyer, other).await;
    priority::admission_view(
        &stand,
        &trade_chain,
        &clock,
        "Step 12 original C4 call",
        first_deal.deal.stream,
        &first_deal.terms,
    )
    .await;
    side.restart_provider(429).await;
    let since = buyer.marks.lock().unwrap().len();
    let (moved, _) = sdk::step12_stream(&app, other, moving).await;
    timing(&stand, &buyer, since, "answer 429", "move");
    assert_eq!(moved.seller(), second_wallet);
    assert_eq!(closed(&buyer, &moved, 1).await[..2], [1, 200]);
    event(&buyer, book, "tee.request.closed", |data| {
        data["stream"] == hex::encode(first_deal.deal.stream)
            && data["n"].as_u64().is_some_and(|n| n != 1)
            && data["status"] == 4
            && data["code"] == 429
    })
    .await;
    let closing = event(&buyer, first_deal.deal.stream, "tee.stream.closing", |_| {
        true
    })
    .await;
    assert_eq!(closing["reason"], 0);
    // The newest offer of the chain now, not of the stand's last read.
    stand.read().await;
    let live = stand.wait("the end of the offer", &withdrawn).await;
    side.restart_provider(200).await;
    assert!(stand.offer(sign).await.signed_at > live.signed_at);
    println!("step 12, the move");

    // The buyer SDK's purchases on both live sellers: a direct or an automatic selection with a
    // manual or an automatic funding.
    let purchases = sdk::purchases(&stand, &app, &first_order, &values, [sign, other]).await;

    // S5: a seller that does not hand over pays what the deal cost the buyer. C2: the application
    // gives up on the call that waits for the handover, and the buyer client closes the deal; C6:
    // the buyer client ends each deal after its closing time. The second seller takes the model
    // out of its `config`, so it has no offer in the book (P2, P8), and the host of the first one
    // dies after its `sell`.
    let gone = |view: &View| {
        let mut offers = buyer.candidates(view, MODEL).into_iter();
        (!offers.any(|offer| offer.miner_pubkey == other)).then_some(())
    };
    let withdraw = async {
        second_seller.configure("models", json!({})).await;
        seen(&buyer, "the second seller without an offer", gone).await;
    };
    let stale = purchases.stale.clone();
    sdk::direct_refused(&stand, &app, &first_order, stale, withdraw).await;
    sdk::no_substitute(&app, &first_order, purchases.stale.clone(), seller_wallet).await;
    // Buyer B ends its lease before the first seller program stops for good.
    rentals.await.unwrap();
    println!("buyer B");
    program.abort();
    candidate(&buyer, sign).await;
    let waiting = {
        let app = app.clone();
        tokio::spawn(async move { app.chat(call("no handover"), None).await.is_ok() })
    };
    let mut known = vec![
        deal.deal.stream,
        second.deal.stream,
        limited.deal.stream,
        first_deal.deal.stream,
        moved.deal.stream,
    ];
    known.extend(
        purchases
            .bought
            .iter()
            .map(|bought| bought.deal.deal.stream),
    );
    let created = |view: &View| {
        let terms = ordered(view, book, buyer_wallet)?;
        let stream: [u8; 64] = terms[..64].try_into().unwrap();
        let funded = view.newest(stream, "tee.stream.funded", |_| true).is_some();
        (funded && !known.contains(&stream)).then_some(stream)
    };
    let third = seen(&buyer, "the deal without a handover", created).await;
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    event(&buyer, third, "tee.stream.closing", |_| true).await;
    // C2, C1: the next call of that session chooses without the first seller, so it takes the
    // second one once that offers again. No offer of the second seller stays in the book after
    // this test (P2, P8).
    let models = json!({MODEL:{(profile_of(MODEL)):{"prices":stand.record["prices"],"deals":10_000,"context_length":4096}}});
    second_seller.configure("models", models).await;
    candidate(&buyer, other).await;
    sdk::served(&app, "no handover").await;
    assert_eq!(
        buyer.deal("no handover", MODEL).unwrap().seller(),
        second_wallet
    );
    second_seller.configure("models", json!({})).await;
    seen(&buyer, "the second seller without an offer", gone).await;
    stand.forward(1500).await;
    for (stream, handover) in [
        (deal.deal.stream, 1),
        (second.deal.stream, 1),
        (limited.deal.stream, 1),
        (first_deal.deal.stream, 1),
        (third, 0),
    ] {
        let of = |data: &Value| data["stream"] == hex::encode(stream);
        let ended = event(&buyer, book, "tee.stream.ended", of).await;
        assert_eq!(ended["handover"], handover);
        assert_eq!(ended["seller_wallet"], hex::encode(seller_wallet));
    }
    sdk::settled(&stand, &purchases).await;
    stand.received(buyer_wallet, third, &[deal_money]).await;
    println!("step 16");

    // S10, W7, M3: the paid work of the deal in the seller's Boosts contract; the second deal has
    // no paid amount.
    let boosts = account(stand.record["boosts"].as_str().unwrap());
    let number = |data: &Value, name: &str| match &data[name] {
        Value::String(text) => text.parse::<u128>().unwrap(),
        number => number.as_u64().unwrap().into(),
    };
    let commission = paid * number(market, "commission_bp");
    let expected = [
        3 * 812,
        0,
        3 * 500,
        3 * paid,
        3 * commission.div_ceil(10_000),
        3,
    ];
    let work = |events: &[Event]| {
        let of_deal = |e: &&Event| {
            e.source == boosts
                && e.name == "tee.boosts.paid"
                && e.data["stream"] == hex::encode(deal.deal.stream)
                && e.data["model_hash"] == hex::encode(Sha256::digest(MODEL))
        };
        let names = [
            "input",
            "cached",
            "output",
            "amount",
            "commission",
            "paid_n",
        ];
        let sum = |name| -> u128 {
            let of_deal = events.iter().filter(of_deal);
            of_deal.map(|e| number(&e.data, name)).sum()
        };
        (names.map(sum) == expected).then_some(())
    };
    stand.wait("paid work", work).await;
    println!("step 18");
}

/// Scenario 4.7, P3, P15, S5: the seller program closes the deals of its lost keys and a deal that its
/// buyer left, and nobody closes a deal in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_seller_program_closes_the_deals_of_its_old_keys_and_an_abandoned_one() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let book = stand.book();
    let (seller_wallet, _) = stand.wallet("developer");
    let (buyer_wallet, _) = stand.wallet(BUYER);
    let (other_wallet, _) = stand.wallet("user");
    let values = stand.values().await;
    let [_, market] = &values;
    let seconds = |name: &str| market[name].as_u64().unwrap() + 60;
    // C11: the buyer leaves each deal after its first request, so its client does nothing in the
    // background, and the seller program alone closes the deals.
    let (buyer, follow) = stand.buyer().await;
    follow.abort();
    let closes = |deal: &Open| stand.sent(deal.deal.stream, "stream.close");
    let closing = async |deal: &Open, reason: u64| {
        let of = |data: &Value| data["reason"] == reason;
        stand
            .event(deal.deal.stream, "tee.stream.closing", of)
            .await;
        assert_eq!(closes(deal), 1);
    };
    let ended = async |deal: &Open| {
        let of = |data: &Value| data["stream"] == hex::encode(deal.deal.stream);
        let ended = stand.event(book, "tee.stream.ended", of).await.data;
        assert_eq!(ended["handover"], 1);
        assert_eq!(ended["seller_wallet"], hex::encode(seller_wallet));
        let of = |data: &Value| data["from"] == hex::encode(deal.deal.stream);
        stand.event(buyer_wallet, "tee.received", of).await;
        assert_eq!(closes(deal), 2);
    };

    // P3: a seller program with new keys closes the deal of the lost ones at its start.
    let first = Program::start(&stand, &[MODEL]).await;
    let (old, _) = dealt(&buyer, first.side.sign(), "the old keys").await;
    first.task.abort();
    let second = Program::start(&stand, &[MODEL]).await;
    closing(&old, 1).await;
    let (deal, _) = dealt(&buyer, second.side.sign(), "the abandoned deal").await;
    stand
        .send("user", &deal.deal.stream, "stream.close", &[0], 0)
        .await;
    let not_expired = |data: &Value| data["status"] == 1402;
    let failed = stand.event(other_wallet, "tee.call.failed", not_expired);
    failed.await;

    // P15: the second close after the closing time, and the first one after the idle time.
    stand.forward(seconds("closing_s")).await;
    ended(&old).await;
    assert_eq!(closes(&deal), 0);
    stand.forward(seconds("stream_idle_s")).await;
    closing(&deal, 0).await;
    stand.forward(seconds("closing_s")).await;
    ended(&deal).await;
    second.task.abort();
    println!("step 21");
}

/// Scenario 4.8, P3, P5, P8: a restarted seller program goes on with its deal, with its offer and with the
/// certificate that it had not sent, and renews its registration while the deal is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn a_restarted_seller_program_goes_on_and_renews_its_registration() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let book = stand.book();
    let (seller_wallet, _) = stand.wallet("developer");
    // V11: the registration that this program renews lives 3,600 s, so that its halfway point (P5)
    // comes before the deal has been idle for its `stream_idle_s`.
    let verifier = stand.shared("tee_verifier_snp");
    let lifetime = 3_600;
    let times = json!({"challenge_s":600,"registration_s":lifetime});
    stand
        .relay("tee_verifier_snp", "tee.set_times", &times)
        .await;
    let set = |data: &Value| data["registration_s"] == lifetime;
    stand.event(verifier, "tee.verifier.times", set).await;
    // B1: an offer under this shorter registration may not shorten the replay horizon that a book
    // keeps for the seller's earlier offers, which lived under a longer registration; the chain
    // first passes that horizon.
    stand.read().await;
    let horizon = {
        let seen = stand.seen.lock().unwrap();
        let ours = |e: &&Event| {
            e.name == "tee.offer.stored" && e.data["seller_wallet"] == hex::encode(seller_wallet)
        };
        let stored = seen.iter().filter(ours);
        stored.filter_map(|e| e.data["expires_at"].as_u64()).max()
    };
    if let Some(horizon) = horizon.filter(|horizon| *horizon >= stand.now()) {
        stand.forward(horizon + 1 - stand.now()).await;
    }
    let mut program = Program::start(&stand, &[MODEL]).await;
    let sign = program.side.sign();
    let (buyer, _) = stand.buyer().await;
    let session = "the restart";
    let offer = candidate(&buyer, sign).await;
    let of_miner = |data: &Value| data["miner_pubkey"] == hex::encode(sign);
    let registration = stand.event(seller_wallet, "tee.registration", of_miner);
    let registration = registration.await.data;
    let challenges = stand.sent(verifier, "tee.challenge");

    // P10: the program reads the handover, which its event view does not have yet, for the first
    // request.
    program.chain.behind.store(true, Ordering::SeqCst);
    let first = served(&buyer, session).await;
    let deal = buyer.deal(session, MODEL).unwrap();
    let at = deal.at.lock().unwrap().clone();
    program.chain.behind.store(false, Ordering::SeqCst);
    assert_eq!(closed(&buyer, &deal, first).await[..2], [1, 200]);
    // Then the stand takes no message of the program, so the invoice of the next request stays in
    // its state.
    let live = stand.offer(sign).await;
    program.chain.down.store(true, Ordering::SeqCst);
    let kept = served(&buyer, session).await;
    program.tried("invoice").await;
    assert_eq!(stand.sent(deal.deal.stream, "stream.invoice"), 1);
    program.restart(&stand).await;

    // P3: the certificate that was not sent. P16: the endpoint once more. P8: the old offer goes
    // before the new one.
    assert_eq!(closed(&buyer, &deal, kept).await[..2], [1, 200]);
    let gone = |events: &[Event]| {
        events
            .iter()
            .any(|e| deleted(&book, &live, e))
            .then_some(())
    };
    stand.wait("the end of the old offer", gone).await;
    assert!(stand.offer(sign).await.signed_at > live.signed_at);
    let again = |view: &View| {
        let of_deal = view.of_deal(book, deal.deal.stream);
        let mut handovers = of_deal.filter(|e| e.name == "tee.stream.handover");
        Some(deal.deal.endpoint(&handovers.nth(1)?.data).unwrap())
    };
    assert_eq!(seen(&buyer, "the second handover", again).await, at);
    // P10: the deal goes on, and the used numbers stay used.
    let n = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    let client = buyer::client(deal.deal.tls_spki_sha256);
    for n in [first, kept] {
        let used = deal.deal.request(&client, &at, n).json(&call(session));
        buyer::own_answer(used.send().await.unwrap(), 410, "closed").await;
    }
    println!("step 24, restart");

    // P5: halfway between `issued_at` and `expires_at`, and not before.
    let [issued, expires] = ["issued_at", "expires_at"].map(|f| registration[f].as_u64().unwrap());
    assert_eq!(expires - issued, lifetime);
    let due = issued + (expires - issued) / 2;
    stand.forward(due - 300 - stand.now()).await;
    program.reads(due - 300).await;
    let n = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    stand.forward(due + 30 - stand.now()).await;
    let renewed = |data: &Value| of_miner(data) && data["issued_at"].as_u64().unwrap() >= due;
    let renewed = stand.event(seller_wallet, "tee.registration", renewed);
    let renewed = renewed.await.data;
    assert!(renewed["expires_at"].as_u64() > registration["expires_at"].as_u64());
    // W4, S3: the invoice with the renewed registration is paid.
    let n = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    let own = |data: &Value| data["caller"] == hex::encode(seller_wallet);
    let challenge = stand.event(verifier, "tee.challenge", own).await.data;
    // V11: `challenge_s` of the stand.
    assert!(challenge["expires_at"].as_u64().unwrap() >= due + 600);
    assert_eq!(stand.sent(verifier, "tee.challenge"), challenges + 1);
    assert_eq!(stand.sent(deal.deal.stream, "tee.stream.handover"), 2);
    assert_eq!(stand.sent(deal.deal.stream, "stream.close"), 0);
    // S3, S9: the second handover pays nothing back.
    let handover_fee = stand.handover_return(offer.slot_backing);
    let paid = 812 + 2 * 500;
    let received = [handover_fee, paid, paid, paid, paid, paid];
    stand
        .received(seller_wallet, deal.deal.stream, &received)
        .await;
    program.task.abort();
    // V11: the stand's lifetimes of §6 again, for the next tests.
    let times = json!({"challenge_s":600,"registration_s":86_400});
    stand
        .relay("tee_verifier_snp", "tee.set_times", &times)
        .await;
    println!("step 25, renewal");
}

/// Scenario 4.3, P2, P8, N3: the seller program's offer follows its pair, its provider and its `config`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_offer_follows_its_pair_its_provider_and_the_config() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let book = stand.book();
    // P8; T §10.9: the probe of the model fails at the start, so the model is not offered until a
    // probe passes.
    let mut side = MinerSide::start(8000, false).await;
    side.restart_provider(500).await;
    stand.read().await;
    let sells = stand.sent(book, "market.sell");
    let mut program =
        Program::begin(&stand, "developer", side, &[MODEL], listen().await, None).await;
    let sign = program.side.sign();
    let time = stand.now() + 60;
    stand.forward(60).await;
    program.reads(time).await;
    stand.read().await;
    assert_eq!(stand.sent(book, "market.sell"), sells);
    program.side.read_status().await;
    let probe = &program.side.status["profiles"][profile_of(MODEL)]["probe"][MODEL];
    assert_eq!(probe["ok"], false, "{probe}");
    program.side.restart_provider(200).await;
    let offered = async |length: u32, prices: [u64; 3]| {
        let of = |events: &[Event]| {
            let live = |e: &&Event| {
                e.source == book
                    && e.name == "tee.offer.stored"
                    && e.data["miner_pubkey"] == hex::encode(sign)
            };
            let stored = Offer::stored(&events.iter().rev().find(live)?.data)?;
            let gone = events.iter().any(|e| deleted(&book, &stored, e));
            (!gone && stored.context_length == length && stored.prices == prices).then_some(stored)
        };
        stand.wait("the offer", of).await
    };
    let withdrawn = async |offer: &Offer| {
        let gone = |events: &[Event]| {
            events
                .iter()
                .any(|e| deleted(&book, offer, e))
                .then_some(())
        };
        stand.wait("the end of the offer", gone).await;
    };
    let prices: [u64; 3] = serde_json::from_value(stand.record["prices"].clone()).unwrap();
    let offer = offered(4096, prices).await;

    // P8, P13: no offer while the guest clock cannot follow a later block, and an offer again once
    // it can.
    program.clock.fail.store(true, Ordering::SeqCst);
    stand.forward(60).await;
    withdrawn(&offer).await;
    let sells = stand.sent(book, "market.sell");
    stand.forward(60).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    stand.read().await;
    assert_eq!(stand.sent(book, "market.sell"), sells);
    program.clock.fail.store(false, Ordering::SeqCst);
    assert!(offered(4096, prices).await.signed_at > offer.signed_at);

    // P2: a new configured context bound of the pair is offered at once, and nothing for another
    // pair's.
    let sells = stand.sent(book, "market.sell");
    let bounded = |length: u32| json!({MODEL:{(profile_of(MODEL)):{"prices":prices,"deals":10_000,"context_length":length}}});
    program.configure("models", bounded(2048)).await;
    offered(2048, prices).await;
    assert_eq!(stand.sent(book, "market.sell"), sells + 1);
    program.configure("models", bounded(4096)).await;
    offered(4096, prices).await;

    // P2: other prices, no model, and the model again.
    let offer = offered(4096, prices).await;
    let other = prices.map(|price| price + 1);
    let models = |prices| json!({MODEL:{(profile_of(MODEL)):{"prices":prices,"deals":10_000,"context_length":4096}}});
    program.configure("models", models(other)).await;
    let changed = offered(4096, other).await;
    assert!(changed.signed_at > offer.signed_at);
    program.configure("models", json!({})).await;
    withdrawn(&changed).await;
    program.configure("models", models(prices)).await;
    offered(4096, prices).await;
    program.task.abort();
    println!("step 26, offers");
}

/// T §18 item 9, B3–B5, P2, P8: the offers and funded slots of two providers
/// in one book belong to their pairs, even when the seller wallet is the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn one_wallet_offers_one_model_from_two_providers() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let book = stand.book();
    let buyer_wallet = stand.wallet(BUYER).0;
    let primary = fixture::PROVIDER;
    let alternate = fixture::SECOND_PROVIDER;
    let first_prices = [1_000_000, 250_000, 2_000_000];
    let other_prices = [2_000_000, 500_000, 4_000_000];
    let settings = |prices: [u64; 3]| json!({"prices":prices,"deals":1,"context_length":4096});
    let mut models = json!({MODEL:{primary:settings(first_prices)}});
    let side = MinerSide::with_shared_model(8).await;
    let mut program = Program::begin(
        &stand,
        "developer",
        side,
        &[MODEL],
        listen().await,
        Some(models.clone()),
    )
    .await;
    let sign = program.side.sign();
    let seller_wallet = stand.wallet("developer").0;
    let offers = |events: &[Event], provider: &str| {
        let event = events.iter().rev().find(|e| {
            e.source == book
                && e.name == "tee.offer.stored"
                && e.data["miner_pubkey"] == hex::encode(sign)
                && e.data["provider"] == hex::encode(buyer::digest(provider))
        })?;
        let offer = Offer::stored(&event.data)?;
        (!events.iter().any(|e| deleted(&book, &offer, e))).then_some(offer)
    };
    let offered = async |provider, prices| {
        stand
            .wait("the provider's offer", |events| {
                offers(events, provider).filter(|offer| offer.prices == prices)
            })
            .await
    };
    let first = offered(primary, first_prices).await;
    assert!(offers(&stand.seen.lock().unwrap(), alternate).is_none());
    models[MODEL][alternate] = settings(other_prices);
    program.configure("models", models.clone()).await;
    let other = offered(alternate, other_prices).await;
    assert_eq!(first.seller_wallet, seller_wallet);
    assert_eq!(other.seller_wallet, seller_wallet);
    assert_eq!(first.context_length, other.context_length);
    assert_eq!(
        offered(primary, first_prices).await.signed_at,
        first.signed_at
    );

    let values = stand.values().await;
    let [first_keys, refused_keys, other_keys] = std::array::from_fn(|_| Keys::fresh());
    let orders = [
        (first_keys, &first),
        (refused_keys, &first),
        (other_keys, &other),
    ];
    let mut refused_nonce = None;
    {
        // B5, P8: the same pair cannot spend its one funded slot twice while
        // the program's event view is held, and the other pair has its own slot.
        let _view = program.chain.reads.write().await;
        let wallet = StandChain::new(stand.endpoint.clone(), buyer_wallet).unwrap();
        for (i, (keys, offer)) in orders.iter().enumerate() {
            let fields = buyer::order(offer, keys);
            let money = stand.deal_money(offer, &values) + tee_market_api::BOOK_FEE;
            let reply = stand
                .send(BUYER, &book, "market.order", &fields, money)
                .await;
            if i == 1 {
                refused_nonce = wallet.committed_send_nonce(&reply, &book);
            }
        }
    }
    let deployed = |events: &[Event], keys: &Keys| {
        events
            .iter()
            .filter(|e| e.source == book && e.name == "tee.stream.deployed")
            .filter_map(|e| buyer::decode_terms(book, &e.data))
            .find(|terms| terms[192..224] == keys.sign.verifying_key().to_bytes())
    };
    let mut streams = Vec::new();
    for i in [0, 2] {
        let (keys, offer) = &orders[i];
        let terms = stand
            .wait("the deal of this provider", |events| deployed(events, keys))
            .await;
        assert_eq!(terms[64..128], seller_wallet);
        assert_eq!(
            buyer::provider(&terms),
            Some(buyer::digest(&offer.provider))
        );
        assert_eq!(
            [320, 328, 336].map(|at| u64::from_be_bytes(terms[at..at + 8].try_into().unwrap())),
            offer.prices
        );
        let stream = terms[..64].try_into().unwrap();
        stand.event(stream, "tee.stream.funded", |_| true).await;
        streams.push(stream);
    }
    assert!(deployed(&stand.seen.lock().unwrap(), &orders[1].0).is_none());
    let refused_nonce = refused_nonce.expect("the wallet sent the refused B4");
    assert!(stand.seen.lock().unwrap().iter().any(|e| {
        e.source == buyer_wallet
            && e.name == "tee.call.failed"
            && e.data["to"] == hex::encode(book)
            && e.data["nonce"] == refused_nonce
            && e.data["status"] == 1301
    }));
    for offer in [&first, &other] {
        stand
            .wait("the depleted provider's offer", |events| {
                events
                    .iter()
                    .any(|e| deleted(&book, offer, e))
                    .then_some(())
            })
            .await;
    }
    // The cheaper pair can fund a replacement when its deal starts closing.
    // The alternate pair is still at its own cap.
    stand
        .send(BUYER, &streams[0], "stream.close", &[0], 0)
        .await;
    stand
        .event(streams[0], "tee.stream.closing", |_| true)
        .await;
    let replacement = offered(primary, first_prices).await;
    assert!(replacement.signed_at > first.signed_at);
    assert!(offers(&stand.seen.lock().unwrap(), alternate).is_none());
    stand
        .send(BUYER, &streams[1], "stream.close", &[0], 0)
        .await;
    stand
        .event(streams[1], "tee.stream.closing", |_| true)
        .await;
    let other = offered(alternate, other_prices).await;

    // Price changes and removals affect only the selected pair. Equal prices
    // and context lengths still leave two distinct offers in the same book.
    models[MODEL][primary] = settings(other_prices);
    program.configure("models", models.clone()).await;
    let equal = offered(primary, other_prices).await;
    assert_ne!(equal.provider, other.provider);
    assert_eq!(
        offered(alternate, other_prices).await.signed_at,
        other.signed_at
    );
    models[MODEL].as_object_mut().unwrap().remove(primary);
    program.configure("models", models).await;
    stand
        .wait("the removed provider's offer", |events| {
            events
                .iter()
                .any(|e| deleted(&book, &equal, e))
                .then_some(())
        })
        .await;
    assert_eq!(
        offered(alternate, other_prices).await.signed_at,
        other.signed_at
    );
    program.configure("models", json!({})).await;
    stand
        .wait("the remaining provider's offer", |events| {
            events
                .iter()
                .any(|e| deleted(&book, &other, e))
                .then_some(())
        })
        .await;
    program.task.abort();
}

/// Scenarios 4.2 and 4.7, K4, P3, P17: with a critical change of its platform the seller program withdraws
/// its offer and ends its deals; then its miner starts fresh, and it starts again with the new keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn a_critical_change_ends_the_deals_before_the_miner_has_new_keys() {
    // The time of the change that the stand's next SNP verifier selection carries
    // (`tests/e2e/market_contracts.py`).
    let effective_at = 1_850_000_001;
    let stand = Arc::new(Stand::open());
    let book = stand.book();
    // G6, #19: the books and each stream contract pay their rent, and anyone may top them up: here
    // each book, whose offers of the earlier steps the program withdraws (P3), and each open stream
    // for the time that the run skips, so that P17 can close the deals of the earlier steps. The
    // stand's rent is one SHELL per second for each byte of the account and of its chunk overhead:
    // each gets twice its own bytes for that time.
    let skipped = effective_at - 1_800 - stand.now();
    stand.read().await;
    let accounts = stand.command("inspect", &[]).await["accounts"].clone();
    let bytes = |to: [u8; 64]| {
        let of = |a: &&Value| account(a["address"].as_str().unwrap()) == to;
        let found = accounts.as_array().unwrap().iter().find(of).unwrap();
        u128::from(found["canonical_byte_length"].as_u64().unwrap())
    };
    let books = stand.record["books"].as_object().unwrap().values();
    let books = books.map(|book| account(book.as_str().unwrap()));
    for to in books.chain(stand.open_streams()) {
        let rent = 2 * bytes(to) * u128::from(skipped);
        stand.send("user", &to, "receive", b"{}", rent).await;
    }
    stand.forward(skipped).await;
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let mut program = Program::start(&stand, &[MODEL]).await;
    let sign = program.side.sign();
    let (buyer, follow) = stand.buyer().await;
    let session = "the critical change";
    let offer = candidate(&buyer, sign).await;
    let (deal, _) = dealt(&buyer, sign, session).await;
    let at = deal.at.lock().unwrap().clone();

    // P2, P16: the buyer client gets the new address of `config`.
    let moved = other_address(at).await;
    program.configure("address", json!(moved)).await;
    let new = |_: &View| (*deal.at.lock().unwrap() == moved).then_some(());
    seen(&buyer, "the new address", new).await;

    // K4, T §15: the change is a code selection of the verifier, which its owner applies by
    // `CODE_UPGRADE`; its opening is the `tee.policy.v1` record of the selected executable, which
    // the operator gives the seller. Selected before its time, the change ends nothing yet.
    let verifier = stand.record["shared"]["tee_verifier_snp"].as_str().unwrap();
    let successor = &stand.record["verifier_snp_successor"];
    let wasm = std::fs::read(successor["wasm"].as_str().unwrap()).unwrap();
    let hash = blake3::hash(&wasm);
    let code_hash = hex::encode(hash.as_bytes());
    let change = tee_seller::policy_opening::policy_opening(&wasm, hash.as_bytes()).unwrap();
    assert_eq!(
        (change.scope.as_str(), change.effective_at, change.critical),
        ("snp:Genoa:*", effective_at, true)
    );
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &wasm);
    let opening = json!({"code_hash":code_hash,"wasm":encoded}).to_string();
    program.seq += 1;
    program
        .side
        .secret(
            program.seq,
            "tool_data",
            "seller/policy",
            opening.as_bytes(),
        )
        .await;
    // M K4, GOSH Sandbox S3 (D2): the daughter image and the customer client hold the stand's
    // SNP verifier executable of the release. Before the upgrade the daughter takes a new pending
    // order of buyer B and the client appraises the daughter release; the leases of the trade
    // step are settled.
    use sandbox_client::{lifecycle::Lifecycle as Lease, sandbox::Chain as _};
    use sandbox_supervisor::lease::Chain as _;
    let world = SandboxWorld::of(&stand);
    let proofs = Arc::new(StandProofs::new(stand.endpoint.clone()).unwrap());
    let daughter = sandbox_hosting_double::stand_chain(
        world.release,
        daughter_release(),
        stand.endpoint.clone(),
    )
    .unwrap()
    .with_verifier("snp", Some(verifier_wasm(&stand)));
    let appraised = async || {
        let (store, snp) = (stand.shared("code_store"), stand.shared("tee_verifier_snp"));
        let k3 = proofs.proved(Some(&store), None, None).await.unwrap().0;
        let snp = proofs.proved(Some(&snp), None, None).await.unwrap().0;
        let trust = daughter_trust(&stand);
        DaughterAppraiser::authorized(
            &trust,
            &world.release,
            &world.manifest,
            &k3,
            &snp,
            stand.now(),
        )
        .is_some()
    };
    let closes = proofs.proved(None, Some(tee_seller::sandbox::LEASE_CLOSED), None);
    let closes = closes.await.unwrap().0;
    let settled: Vec<_> = (closes.iter())
        .filter_map(|(event, _)| {
            let lease = account(&(event.src_dapp_id.clone() + &event.src_account));
            Some((lease, tee_seller::sandbox::lease_closed(event, &lease)?))
        })
        .collect();
    assert!(!settled.is_empty());
    let client = sandbox_client::sandbox::Client {
        chain: CustomerLink::new(&stand, proofs.clone(), None),
        release: world.release,
        connector: Arc::new(Daughter(None)),
        trust: BTreeMap::from([("snp".to_owned(), daughter_trust(&stand))]),
        nitro_verifier_wasms: vec![nitro_verifier_wasm(&stand)],
        manifests: vec![world.manifest.clone()],
        proved: Default::default(),
    };
    let mut nonce = [0; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
    let access = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let request = sandbox_client::order::Request {
        customer_pubkey: client.chain.pubkey,
        access_key: access.verifying_key().to_bytes(),
        profile: world.profile,
        minutes: 60,
        price_per_minute: SANDBOX_PRICE,
        native_fees: 1_000_000_000,
        features: Default::default(),
        seller_wallet: stand.wallet("developer").0,
        inference: None,
        nonce,
    };
    let order = sandbox_client::order::prepare(&world.release, &request).unwrap();
    let funded = client.chain.fund(&order.address, order.principal).await.0;
    assert!(matches!(funded, tee_seller::sandbox::Outcome::Accepted));
    let deployed = client.chain.deploy(&order).await.0;
    assert!(matches!(deployed, tee_seller::sandbox::Outcome::Accepted));
    assert!(daughter.pending_order(&order.address).await.is_some());
    assert!(appraised().await);
    let upgrade = json!({"destination":verifier,
        "target_selected_code_id":successor["selected_code_id"],
        "expected_code_hash":code_hash});
    let upgrade = upgrade.to_string();
    stand
        .call(
            "user",
            stand.gosh(),
            "stand.upgrade",
            upgrade.as_bytes(),
            "CODE_UPGRADE",
        )
        .await;
    let selection = |data: &Value| data["code_hash"] == code_hash;
    stand
        .event(account(verifier), "tee.code.selected", selection)
        .await;
    // D2: the release's executable no longer opens the current selection. The daughter refuses
    // the pending order, so it takes no new assignment, and the client refuses the daughter
    // release; the order stays PENDING and its customer closes it undelivered (X2). The settled
    // leases keep their native close.
    assert!(daughter.pending_order(&order.address).await.is_none());
    assert!(!appraised().await);
    assert!(matches!(
        daughter.lifecycle(&order.address).await,
        Some((_, Lease::Pending, _))
    ));
    let undelivered = client.kill(&order).await.unwrap();
    assert!(!undelivered.delivered);
    assert!(0 < undelivered.refund && undelivered.refund <= order.principal);
    for (lease, close) in &settled {
        let read = daughter.lifecycle(lease).await;
        assert!(matches!(read, Some((_, Lease::Closed { closed, .. }, _)) if closed == *close));
    }
    let n = served(&buyer, session).await;
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    stand.read().await;
    let calls = stand.calls_to(book);
    assert_eq!(stand.sent(deal.deal.stream, "stream.close"), 0);

    // P17: the offer and the deal end with it, and a request admitted before it is finished. C11:
    // the buyer leaves the deal once that request runs, so the seller program alone ends it.
    let (n, _, running) = streaming(&buyer, session).await;
    follow.abort();
    stand.forward(effective_at + 1 - stand.now()).await;
    let key_change = |data: &Value| data["reason"] == 1;
    let closing = stand.event(deal.deal.stream, "tee.stream.closing", key_change);
    let closing = closing.await.data;
    let gone = |events: &[Event]| {
        events
            .iter()
            .any(|e| deleted(&book, &offer, e))
            .then_some(())
    };
    stand.wait("the end of the offer", gone).await;
    // P17: one message to the book, the `withdraw` that ended the offer, and no `sell`.
    assert_eq!(stand.calls_to(book), calls + 1);
    let client = buyer::client(deal.deal.tls_spki_sha256);
    let late = deal
        .deal
        .request(&client, &moved, deal.next())
        .json(&call(session));
    buyer::own_answer(late.send().await.unwrap(), 410, "closed").await;
    running.bytes().await.unwrap();
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);

    // P17: the miner gets the change once the deal has ended (P15).
    program.side.read_status().await;
    assert_eq!(program.side.sign(), sign);
    let sells = stand.sent(book, "market.sell");
    let ends_at = closing["ends_at"].as_u64().unwrap();
    stand.forward(ends_at + 60 - stand.now()).await;
    let of = |data: &Value| data["stream"] == hex::encode(deal.deal.stream);
    stand.event(book, "tee.stream.ended", of).await;
    assert_eq!(stand.sent(deal.deal.stream, "stream.close"), 2);
    assert_eq!(stand.sent(deal.deal.stream, "tee.stream.handover"), 2);
    // K4: the critical change raises the minimum TCB; the machine runs the firmware update that
    // meets it before its miner registers again.
    synthetic_snp::FIRMWARE_UPDATED.store(true, Ordering::SeqCst);
    let program = program.again(&stand).await;
    assert_ne!(program.side.sign(), sign);
    // One `sell` of the new keys before any order.
    candidate(&buyer, program.side.sign()).await;
    stand.read().await;
    assert_eq!(stand.sent(book, "market.sell"), sells + 1);
    let after = "after the change";
    let n = served(&buyer, after).await;
    let deal = buyer.deal(after, MODEL).unwrap();
    assert_eq!(closed(&buyer, &deal, n).await[..2], [1, 200]);
    program.task.abort();
    println!("step 27, critical change");
}

/// P3, P2: a seller program whose `config` no longer selects a model withdraws its offer, hands over and serves none
/// of its deals, and sends the certificate that it kept for one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn a_model_that_the_image_no_longer_lists_is_neither_sold_nor_served() {
    let stand = Arc::new(Stand::open());
    let chain = stand.clone();
    tokio::spawn(async move { chain.blocks().await });
    let [book, second] = [MODEL, SECOND].map(|model| stand.book_of(model));
    let (buyer_wallet, _) = stand.wallet(BUYER);
    // T section 10.9, M P8: deals within the qualified limit of each profile of the stand's miner
    // (64) claim no probe group, whose members, each a whole paced response of the stand's
    // provider, would hold the local slots beyond this test.
    let deals = |model: &str| json!({(profile_of(model)):{"prices":stand.record["prices"],"deals":64,"context_length":4096}});
    let side = MinerSide::start(8000, true).await;
    let settings = json!({MODEL:deals(MODEL),SECOND:deals(SECOND)});
    let mut program = Program::begin(
        &stand,
        "developer",
        side,
        &[MODEL, SECOND],
        listen().await,
        Some(settings),
    )
    .await;
    let sign = program.side.sign();
    let sold = async |after: u64| {
        let of = |data: &Value| {
            data["miner_pubkey"] == hex::encode(sign) && data["signed_at"].as_u64().unwrap() > after
        };
        let stored = stand.event(second, "tee.offer.stored", of).await;
        stored.data["signed_at"].as_u64().unwrap()
    };
    let before = sold(0).await;
    let (buyer, _) = stand.buyer().await;
    let session = "the removed model";
    let (deal, _) = dealt(&buyer, sign, session).await;
    let at = deal.at.lock().unwrap().clone();

    // The stand takes no message of the program: the invoice of the next request stays in its
    // state, and the next deal has no endpoint.
    let live = stand.offer(sign).await;
    program.chain.down.store(true, Ordering::SeqCst);
    let kept = served(&buyer, session).await;
    program.tried("invoice").await;
    let waiting = {
        let buyer = buyer.clone();
        tokio::spawn(async move { buyer.chat(call("no endpoint"), None).await })
    };
    let created = |view: &View| {
        let terms = ordered(view, book, buyer_wallet)?;
        let stream: [u8; 64] = terms[..64].try_into().unwrap();
        (stream != deal.deal.stream).then_some(stream)
    };
    let next = seen(&buyer, "the next deal", created).await;
    program.tried("handover").await;
    stand.read().await;
    let sells = stand.sent(book, "market.sell");

    // P2, T section 9.4: the seller sells only what the accepted `config` selects.
    program
        .configure("models", json!({SECOND:deals(SECOND)}))
        .await;
    program.restart(&stand).await;
    let gone = |events: &[Event]| {
        let deleted = |e: &Event| deleted(&book, &live, e);
        events.iter().any(deleted).then_some(())
    };
    stand.wait("the end of the offer", gone).await;
    assert_eq!(closed(&buyer, &deal, kept).await[..2], [1, 200]);

    // P8: the program, which withdraws its offers when it starts, sells the other model again.
    let gone = |events: &[Event]| {
        let of = |e: &Event| {
            e.source == second
                && e.name == "tee.offer.deleted"
                && e.data["signed_at"] == before
                && e.data["provider"] == hex::encode(buyer::digest(profile_of(SECOND)))
        };
        events.iter().any(of).then_some(())
    };
    stand.wait("the end of the other offer", gone).await;
    sold(before).await;
    let client = buyer::client(deal.deal.tls_spki_sha256);
    let response = loop {
        let request = deal.deal.request(&client, &at, deal.next());
        let response = request.json(&call(session)).send().await.unwrap();
        if response.status() != 503 {
            break response;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    assert!(response.status().is_client_error());
    assert_eq!(stand.sent(book, "market.sell"), sells);
    assert_eq!(stand.sent(deal.deal.stream, "tee.stream.handover"), 1);
    assert_eq!(stand.sent(next, "tee.stream.handover"), 0);
    // C2: the application gives up on the call that waits for the handover, and the buyer client
    // closes that deal.
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    event(&buyer, next, "tee.stream.closing", |_| true).await;
    program.task.abort();
    println!("step 28");
}

/// The stand's operator API of a miner for the seller SDK, whatever the machine's address: T §9
/// over the stand's plain HTTP listener. The stand serves no TLS on it, so each answer reports
/// the leaf key the miner's own TLS identity has (T §8.1); the HTTPS check of that key on a
/// real connection is `tee_seller_client::Https`.
struct StandOperator {
    client: reqwest::Client,
    url: String,
    spki: [u8; 32],
    /// The machine addresses the SDK asked for.
    asked: Mutex<Vec<std::net::IpAddr>>,
    config_submissions: Mutex<Vec<u64>>,
}
impl StandOperator {
    fn of(side: &MinerSide) -> Self {
        Self {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            url: side.operator.clone(),
            spki: side.miner.tls_identity().spki_sha256(),
            asked: Mutex::default(),
            config_submissions: Mutex::default(),
        }
    }
}
#[async_trait]
impl tee_seller_client::OperatorApi for StandOperator {
    async fn request(
        &self,
        ip: std::net::IpAddr,
        method: http::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<tee_seller_client::Answer, String> {
        self.asked.lock().unwrap().push(ip);
        if path == "/v1/secrets" {
            if let Some(body) =
                body.filter(|body| body["kind"] == "tool_data" && body["target"] == "seller/config")
            {
                self.config_submissions
                    .lock()
                    .unwrap()
                    .push(body["seq"].as_u64().unwrap());
            }
        }
        let request = self.client.request(method, format!("{}{path}", self.url));
        let request = match body {
            Some(body) => request.json(body),
            None => request,
        };
        let response = request.send().await.map_err(|error| error.to_string())?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(|error| error.to_string())?;
        Ok(tee_seller_client::Answer {
            status,
            body: body.to_vec(),
            spki_sha256: Some(self.spki),
        })
    }
}

/// The chip vendor of the stand's synthetic SNP report, which names no product.
struct Synthetic;
#[async_trait]
impl tee_seller_client::Vendor for Synthetic {
    async fn collateral(
        &self,
        _: &tee_miner_verifier::EvidenceEnvelope,
    ) -> Result<tee_miner_verifier::Collateral, tee_seller_client::Failure> {
        Ok(synthetic_snp::current_collateral())
    }
}

/// The seller SDK's own reader of the stand, apart from the seller program's.
fn client_chain(stand: &Stand, role: &str) -> Link {
    let (wallet, _) = stand.wallet(role);
    let chain = StandChain::new(stand.endpoint.clone(), wallet).unwrap();
    Link {
        stand: chain.with_books(stand.book_code()),
        calls: stand.calls.clone(),
        down: false.into(),
        refused: Mutex::default(),
        behind: false.into(),
        reads: Default::default(),
        ran: stand.ran.clone(),
        role: role.to_owned(),
        observations: Default::default(),
        sells: Mutex::default(),
        books: stand.record["books"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(model, address)| (model.clone(), account(address.as_str().unwrap())))
            .collect(),
        canonical_book: [0; 64],
        book_funding: 0,
        book_trace: None,
        operator: None,
    }
}

/// The seller SDK of the seller wallet of `role` for the miner of `side`, with `owner`'s key:
/// the machine at `address`, or of the owner's order's `deploy.success` without one; `models`
/// is the owner's current `models` value. The stand's sandbox names the seller's Sandbox service.
async fn connect_as(
    stand: &Stand,
    role: &str,
    side: &MinerSide,
    owner: &ed25519_dalek::SigningKey,
    address: Option<std::net::IpAddr>,
    models: Value,
    restore: Option<Value>,
) -> Result<(SellerClient, Arc<StandOperator>), seller_sdk::Error> {
    let (wallet, key) = stand.wallet(role);
    let gosh: [u8; 32] = account(stand.gosh())[..32].try_into().unwrap();
    let nitro = stand.shared("tee_verifier_nitro");
    // The owner's order of the machine, for a client that has no address. P2: a client with the
    // address of the cloud provider's API has no order (O §6.6).
    let (operator, order, ordered) = {
        let seen = stand.seen.lock().unwrap();
        let ordered = seen.iter().rev().filter(|_| address.is_none()).find(|e| {
            e.source == nitro
                && e.name == "deploy.success"
                && e.data["wallet"] == hex::encode(wallet)
        });
        ordered.map_or(([0; 32], 0, None), |e| {
            let address = hex::decode(e.data["address"].as_str().unwrap()).unwrap();
            let address: std::net::IpAddr = String::from_utf8(address).unwrap().parse().unwrap();
            (
                bytes(&e.data, "operator"),
                e.data["order"].as_u64().unwrap(),
                Some(address),
            )
        })
    };
    let config = seller_sdk::Config {
        seller: tee_seller_client::Seller {
            wallet,
            wallet_key: Zeroizing::new(key.to_vec()),
            verifier: stand.shared("tee_verifier_snp"),
            releases: stand.shared("code_store"),
            nitro,
            operator,
            order,
            models,
            address,
            verifier_wasm: None,
        },
        network: gosh,
        owner: owner.clone(),
        policy: synthetic_snp::policy(bytes(&stand.record["sandbox"], "snp_release")),
        sandbox: stand.sandbox.lock().unwrap().as_ref().map(|s| s.release),
        restore,
        on_bound: None,
    };
    let api = Arc::new(StandOperator::of(side));
    let client = SellerClient::connect(
        config,
        Arc::new(client_chain(stand, role)),
        Arc::new(Synthetic),
        api.clone(),
    )
    .await?;
    // P2: without an address the SDK asks only the machine of the owner's order.
    let expected = address.or(ordered).unwrap();
    assert!(api.asked.lock().unwrap().iter().all(|ip| *ip == expected));
    Ok((client, api))
}

/// The applied `config_seq` of the miner reaches `seq`, as the SDK's status reports it, within
/// the stand's observation bound.
async fn applied(stand: &Stand, sdk: &SellerClient, seq: u64) -> seller_sdk::Status {
    let read = async {
        loop {
            let status = sdk.status().await.unwrap();
            if status
                .sale
                .as_ref()
                .is_some_and(|(applied, _)| *applied >= seq)
            {
                return status;
            }
            stand.read().await;
        }
    };
    tokio::time::timeout(MARKET_OBSERVATION, read)
        .await
        .unwrap_or_else(|_| panic!("the miner did not apply config {seq}"))
}

fn seller_sdk_initial_configs_match(submissions: &[u64], sales: &[Option<u64>; 2]) -> bool {
    let Some((_, updates)) = submissions.split_first() else {
        return false;
    };
    submissions.windows(2).all(|seqs| seqs[0] < seqs[1])
        && updates.iter().eq(sales.iter().flatten())
}

fn seller_sdk_standing_offer_matches(offers: &[seller_sdk::OfferInfo], prices: [u64; 3]) -> bool {
    matches!(offers, [offer] if offer.model == MODEL
        && offer.endpoint == profile_of(MODEL)
        && offer.prices == prices
        && offer.context_length == Some(4096)
        && offer.slots > 0)
}

#[test]
fn consolidated_seller_sdk_step_requires_submission_count_and_a_standing_offer() {
    assert!(seller_sdk_initial_configs_match(&[3], &[None, None]));
    assert!(seller_sdk_initial_configs_match(&[3, 4], &[None, Some(4)]));
    assert!(seller_sdk_initial_configs_match(
        &[3, 4, 5],
        &[Some(4), Some(5)]
    ));
    assert!(!seller_sdk_initial_configs_match(&[3, 4], &[None, None]));
    assert!(!seller_sdk_initial_configs_match(
        &[3, 4, 4],
        &[Some(4), Some(5)]
    ));
    assert!(!seller_sdk_standing_offer_matches(&[], [3, 2, 1]));
    assert!(seller_sdk_standing_offer_matches(
        &[seller_sdk::OfferInfo {
            model: MODEL.to_owned(),
            endpoint: profile_of(MODEL).to_owned(),
            context_length: Some(4096),
            prices: [3, 2, 1],
            slots: 1,
            expires_at: Some(100),
        }],
        [3, 2, 1]
    ));
}

/// Scenario 4.10, T §14, P2, P8, V4, V10, W1: the seller application through the public seller
/// SDK. It reads the machine of the owner's order in the Nitro verifier's `deploy.success`,
/// verifies and binds the miner, installs the seller wallet, grants two providers and sells a
/// model of each at its own prices; the SDK's client prepares the collateral through the seller
/// wallet and passes the key of its entry in one initial `config`. Sales made before the key
/// join that config; sales made later submit their own update. The seller program registers the
/// miner and offers both pairs. A price and cap change and a withdrawal
/// change exactly their pair; a reconnection refreshes the collateral with the owner's current
/// `config` and brings no withdrawn pair back; another owner key gets nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "tests/e2e/market_run.py runs it over a prepared local stand"]
async fn the_sellers_client_prepares_the_collateral_through_the_seller_wallet() {
    let stand = Arc::new(Stand::open());
    let blocks = stand.clone();
    tokio::spawn(async move { blocks.blocks().await });
    // K4: the critical change of the run (step 27) is in force; the machine runs the firmware
    // update that meets it.
    synthetic_snp::FIRMWARE_UPDATED.store(true, Ordering::SeqCst);
    let nitro = stand.shared("tee_verifier_nitro");
    let (seller_wallet, _) = stand.wallet("developer");
    let of_seller = |data: &Value| data["wallet"] == hex::encode(seller_wallet);
    let delivered = stand.event(nitro, "deploy.success", of_seller).await;
    let address = hex::decode(delivered.data["address"].as_str().unwrap()).unwrap();
    let address: std::net::IpAddr = String::from_utf8(address).unwrap().parse().unwrap();

    // P1: the miner and its seller program; the owner's application has not connected yet.
    let mut side = MinerSide::start(8000, true).await;
    let sign = side.sign();
    // P1, P2: the program's start waits for the wallet that the SDK's connection installs, so
    // both run at once. `connect_as` checks that the SDK asks only the machine of `deploy.success`.
    let listener = listen().await;
    let ((_, _, task), connected) = tokio::join!(
        Program::run(&stand, "developer", &side, listener),
        connect_as(
            &stand,
            "developer",
            &side,
            &side.owner,
            None,
            json!({}),
            None
        )
    );
    let (sdk, operator) = connected.unwrap();
    side.read_status().await;
    assert_eq!(
        side.status["owner_binding"]["owner_contract"]["account_id"],
        hex::encode(&seller_wallet[32..])
    );
    assert!(!side.status["tool_data"]["seller"]["wallet"].is_null());
    // T §9.2, §14 step 3: another owner key gets no binding and sends no secret.
    let last_seq = side.status["last_seq"].clone();
    let stranger = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let refused = connect_as(
        &stand,
        "developer",
        &side,
        &stranger,
        Some(address),
        json!({}),
        None,
    )
    .await;
    assert!(matches!(refused, Err(seller_sdk::Error::Identity(_))));
    side.read_status().await;
    assert_eq!(side.status["last_seq"], last_seq);
    println!("SDK seller connect");

    // T §9.4, P2, P8: two providers and one model of each, at its own prices.
    for endpoint in [profile_of(MODEL), profile_of(SECOND)] {
        let key = Zeroizing::new("LOCAL_BENCH_KEY".to_owned());
        sdk.set_provider(endpoint, Some(key)).await.unwrap();
    }
    let models = sdk.models().await.unwrap();
    for model in [MODEL, SECOND] {
        let found = models.iter().find(|m| m.model == model);
        assert_eq!(found.unwrap().endpoint, profile_of(model));
    }
    let prices: [u64; 3] = serde_json::from_value(stand.record["prices"].clone()).unwrap();
    let second_prices = prices.map(|price| price + 2);
    let sale = |model: &str, prices, slots| SellOptions {
        model: model.to_owned(),
        endpoint: profile_of(model).to_owned(),
        prices,
        slots,
        context_length: Some(4096),
    };
    // P2: the first collateral input can be accepted before, between or after these sales.
    let sales = [
        sdk.sell(sale(MODEL, prices, 2)).await.unwrap().accepted,
        sdk.sell(sale(SECOND, second_prices, 1))
            .await
            .unwrap()
            .accepted,
    ];
    // P2, P4: the seller program registers the miner with the original collateral of `config`.
    let of_miner = |data: &Value| data["miner_pubkey"] == hex::encode(sign);
    stand
        .event(seller_wallet, "tee.registration", of_miner)
        .await;
    let collateral = json!(synthetic_snp::current_collateral());
    let config = |models: Value| {
        let address = std::net::SocketAddr::new(address, 8701).to_string();
        json!({"address":address,"collateral":collateral,"models":models})
    };
    let pair =
        |prices: [u64; 3], deals: u32| json!({"prices":prices,"deals":deals,"context_length":4096});
    let both = json!({MODEL:{(profile_of(MODEL)):pair(prices, 2)},
        SECOND:{(profile_of(SECOND)):pair(second_prices, 1)}});
    let accepted = || async {
        let reply = side.seller_tool().get("http://miner/v1/tool/data/config");
        let bytes = reply.send().await.unwrap().bytes().await.unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    assert_eq!(accepted().await["models"], both);
    let submissions = operator.config_submissions.lock().unwrap().clone();
    assert!(
        seller_sdk_initial_configs_match(&submissions, &sales),
        "initial config submissions {submissions:?}, sale updates {sales:?}"
    );

    // P8, G10: each pair's own offer in its model's book, at its own prices.
    let live = |events: &[Event], model: &str, prices: [u64; 3]| {
        let book = stand.book_of(model);
        let event = events.iter().rev().find(|e| {
            e.source == book
                && e.name == "tee.offer.stored"
                && e.data["miner_pubkey"] == hex::encode(sign)
        })?;
        let offer = Offer::stored(&event.data)?;
        let gone = events.iter().any(|e| deleted(&book, &offer, e));
        (!gone && offer.prices == prices).then_some(offer)
    };
    stand
        .wait("the first pair's offer", |events| {
            live(events, MODEL, prices)
        })
        .await;
    let second = stand
        .wait("the second pair's offer", |events| {
            live(events, SECOND, second_prices)
        })
        .await;
    println!("SDK seller sale");

    // P2, P8: a new price and cap of one pair; the measured seller applies the accepted
    // sequence, re-offers that pair and reports its requested cap.
    let new_prices = prices.map(|price| price + 1);
    let changed = sdk.sell(sale(MODEL, new_prices, 3)).await.unwrap();
    let seq = changed.accepted.unwrap();
    let status = applied(&stand, &sdk, seq).await;
    let (_, pairs) = status.sale.unwrap();
    let key = (MODEL.to_owned(), profile_of(MODEL).to_owned());
    assert_eq!(pairs[&key].requested, Some(3));
    stand
        .wait("the changed offer", |events| {
            live(events, MODEL, new_prices)
        })
        .await;
    // P2, P8: withdrawing the second pair ends its offer and leaves the first one.
    let withdrawn = sdk.withdraw(SECOND, profile_of(SECOND)).await.unwrap();
    let seq = withdrawn.accepted.unwrap();
    let book = stand.book_of(SECOND);
    stand
        .wait("the withdrawn offer", |events| {
            events
                .iter()
                .any(|e| deleted(&book, &second, e))
                .then_some(())
        })
        .await;
    applied(&stand, &sdk, seq).await;
    let current = json!({MODEL:{(profile_of(MODEL)):pair(new_prices, 3)}});
    assert_eq!(accepted().await, config(current.clone()));
    tokio::time::timeout(MARKET_OBSERVATION, async {
        loop {
            match sdk.offers().await {
                Ok(offers) if seller_sdk_standing_offer_matches(&offers, new_prices) => break,
                Ok(_) | Err(seller_sdk::Error::Unavailable(_)) => stand.read().await,
                Err(error) => panic!("read the standing offer: {error:?}"),
            }
        }
    })
    .await
    .expect("one standing offer with the updated price after withdrawal");
    println!("SDK seller withdraw");

    // T §14, P2: the application reconnects with its current `config` and the original binding
    // proof it kept; the new client supplies the original collateral again and
    // its `config` keeps the current pairs: the withdrawn pair is not offered again.
    let before_reconnect = sdk.status().await.unwrap();
    let (binding, previous) = (before_reconnect.binding, before_reconnect.config_seq);
    drop(sdk);
    stand.read().await;
    let (sdk, _) = connect_as(
        &stand,
        "developer",
        &side,
        &side.owner,
        None,
        current.clone(),
        binding,
    )
    .await
    .unwrap();
    // The refreshed `config`, a new accepted sequence after the previous client's, carries the
    // original collateral and the current pairs.
    let refreshed = async {
        loop {
            let config = accepted().await;
            let seq = sdk.status().await.unwrap().config_seq;
            if config["collateral"] == collateral && seq > previous {
                break (config, seq.unwrap());
            }
            stand.read().await;
        }
    };
    let refreshed = tokio::time::timeout(MARKET_OBSERVATION, refreshed)
        .await
        .expect("the refreshed config");
    assert_eq!(refreshed.0["models"], current);
    let status = applied(&stand, &sdk, refreshed.1).await;
    let (_, pairs) = status.sale.unwrap();
    let second_key = (SECOND.to_owned(), profile_of(SECOND).to_owned());
    assert!(pairs
        .get(&second_key)
        .is_none_or(|pair| pair.requested == Some(0)));
    stand.read().await;
    assert!(live(&stand.seen.lock().unwrap(), SECOND, second_prices).is_none());
    println!("SDK seller refresh");
    drop(sdk);
    task.abort();
    println!("step 29");
}
