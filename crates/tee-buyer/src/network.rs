//! W1, X1: the buyer Wallet on the network, the native transport of the buyer client in
//! production. Its sends are external messages signed with the Wallet key, its events and
//! account reads are the network's authenticated reading.

use crate::{Sent, Wallet};
use async_trait::async_trait;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tee_market_api::{LineCount, Rates};
use tee_miner_provider_api::prices::{self, PriceList as _};
use tee_seller::{
    network::{Account, NetworkChain},
    stream_opening::{stream_package, ExtendedStream},
    wallet_nonce, Chain, Event, SendError,
};
use zeroize::Zeroizing;

/// W1, P13: the buyer's own clock, as the seller's client keeps it: at each chain read it is set
/// to the read's newest block time in milliseconds if it is not set yet or that block is later;
/// it is never set back and runs on between reads.
#[derive(Default)]
pub struct ChainClock(Mutex<Option<(u64, std::time::Instant)>>);

impl ChainClock {
    /// One chain read of the newest block time `ms`.
    pub fn read(&self, ms: u64) {
        let mut clock = self.0.lock().unwrap();
        let now = clock.map(|(at, set)| Self::run(at, set));
        if !matches!(now, Some(now) if ms <= now) {
            *clock = Some((ms, std::time::Instant::now()));
        }
    }
    /// The clock in milliseconds; none before its first setting.
    pub fn now_ms(&self) -> Option<u64> {
        self.0.lock().unwrap().map(|(at, set)| Self::run(at, set))
    }
    fn run(at: u64, set: std::time::Instant) -> u64 {
        let ran = u64::try_from(set.elapsed().as_millis()).unwrap_or(u64::MAX);
        at.saturating_add(ran)
    }
}

/// W1: the buyer Wallet on the network: its sends are external messages signed with its key, and
/// its events are the network's reading.
enum Signer {
    File(std::path::PathBuf),
    Memory(Zeroizing<String>),
}

/// W1: one account and its replaceable signer.
pub struct NetworkWallet {
    chain: Arc<NetworkChain>,
    /// The path of the replaceable signer; none once closed.
    key: Mutex<Option<Signer>>,
    signer_status: Mutex<Option<String>>,
    funding_status: Mutex<Option<String>>,
    /// W1: the Wallet's address, whose `tee.wallet.sent` nonces are read.
    address: [u8; 64],
    /// W1, P13: the newest ingress nonce: its own, reserved or sent, and that of each
    /// `tee.wallet.sent` read.
    nonce: tokio::sync::Mutex<u64>,
    /// W1: the newest ingress nonce that went out or was read; a reserved nonce at or below it
    /// can no longer go out.
    sent: Mutex<u64>,
    /// W1, P13: the clock the nonces follow.
    clock: ChainClock,
    /// The newest block time read, seconds; a failed read never moves it back.
    now: Mutex<u64>,
    /// P19: the original submission of each unresolved W1 call.
    queued: Mutex<BTreeMap<u64, WalletSubmission>>,
    /// C12: the identity of each `tee.wallet.sent` read, and whether this client is its original
    /// sender.
    sends: Mutex<BTreeMap<Vec<u8>, bool>>,
    /// The rows of each report, which follow the same retention as their Book events.
    reports: Mutex<BTreeMap<Vec<u8>, Vec<Event>>>,
}

#[derive(Clone)]
struct WalletSubmission {
    message_hash: [u8; 32],
    node: Option<String>,
}

impl NetworkWallet {
    pub fn new(
        chain: Arc<NetworkChain>,
        key_file: std::path::PathBuf,
        address: [u8; 64],
    ) -> Result<Self, String> {
        Self::open(chain, Signer::File(key_file), address)
    }

    pub fn from_seed(
        chain: Arc<NetworkChain>,
        seed: &[u8; 32],
        address: [u8; 64],
    ) -> Result<Self, String> {
        Self::open(
            chain,
            Signer::Memory(Zeroizing::new(hex::encode(seed))),
            address,
        )
    }

    fn open(chain: Arc<NetworkChain>, signer: Signer, address: [u8; 64]) -> Result<Self, String> {
        chain.bind_wallet(address)?;
        Ok(Self {
            chain,
            key: Mutex::new(Some(signer)),
            signer_status: Mutex::new(None),
            funding_status: Mutex::default(),
            address,
            nonce: tokio::sync::Mutex::new(0),
            sent: Mutex::new(0),
            clock: ChainClock::default(),
            now: Mutex::new(0),
            queued: Mutex::new(BTreeMap::new()),
            sends: Mutex::default(),
            reports: Mutex::default(),
        })
    }

    /// W1: the current signer; none for a key that the Wallet does not name. An unanswered read
    /// is asked again.
    async fn signer(&self) -> Option<Zeroizing<String>> {
        self.answered(|| self.read_signer()).await?
    }

    /// `signer` of one read of the Wallet; its error is a read without an answer.
    async fn read_signer(&self) -> Result<Option<Zeroizing<String>>, String> {
        let loaded = match self.key.lock().unwrap().as_ref() {
            None => return Ok(None),
            Some(Signer::File(file)) => {
                tee_seller::network::read_key(file).map(|key| Zeroizing::new(hex::encode(*key)))
            }
            Some(Signer::Memory(bytes)) => Ok(bytes.clone()),
        };
        let mut unread = None;
        let verified = async {
            let bytes = loaded?;
            let public = tee_seller::network::wallet_public(bytes.as_bytes())?;
            let read = self.chain.wallet_binding(self.address).await;
            let (_, current) = read.inspect_err(|error| unread = Some(error.clone()))?;
            if current != Some(public) {
                return Err("Wallet operational key cleared or replaced. Signing paused.".into());
            }
            Ok::<_, String>(bytes)
        }
        .await;
        let mut status = self.signer_status.lock().unwrap();
        let problem = verified.as_ref().err().cloned();
        if problem != *status {
            if let Some(reason) = &problem {
                eprintln!("Wallet signing paused: {reason}")
            } else {
                eprintln!("Wallet signing resumed")
            }
            *status = problem;
        }
        if let Some(error) = unread {
            return Err(error);
        }
        Ok(verified.ok().filter(|_| self.key.lock().unwrap().is_some()))
    }

    /// W7: whether the Boosts account of the Wallet can take new work. The error is a read without
    /// an answer.
    async fn ready_for_work(&self) -> Result<bool, String> {
        let read = self.chain.read_working_balance().await;
        let unread = read.as_ref().err().cloned();
        let outcome = read.unwrap_or_else(Err);
        let allowed = outcome.is_ok();
        let notice = outcome.unwrap_or_else(Some);
        let mut status = self.funding_status.lock().unwrap();
        if *status != notice {
            if let Some(reason) = &notice {
                eprintln!("{reason}")
            }
            *status = notice;
        }
        unread.map_or(Ok(allowed), Err)
    }

    /// Wait for a chain read while this Wallet is open.
    async fn answered<T, F>(&self, read: impl Fn() -> F) -> Option<T>
    where
        F: std::future::Future<Output = Result<T, String>>,
    {
        until_answered(self.chain.block_production(), read, || {
            self.key.lock().unwrap().is_none()
        })
        .await
    }

    /// P19: keeps the hash and the node of a message that may still run; false on a refusal.
    fn handed(&self, nonce: u64, message_hash: [u8; 32]) {
        self.queued.lock().unwrap().insert(
            nonce,
            WalletSubmission {
                message_hash,
                node: None,
            },
        );
    }

    fn keep(&self, nonce: u64, result: Result<(), SendError>) -> bool {
        match result {
            Err(SendError::Refused(_)) => false,
            Err(SendError::Unknown {
                message_hash: Some(hash),
                node,
            }) => {
                // A concurrent event read may already have retired the submission.
                let mut queued = self.queued.lock().unwrap();
                if let Some(sent) = queued.get_mut(&nonce) {
                    if hash == hex::encode(sent.message_hash) {
                        sent.node = node;
                    }
                }
                true
            }
            _ => true,
        }
    }

    /// W1: one signed message; its ingress nonce, none when nothing went out.
    pub async fn send_nonce(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> Option<u64> {
        self.submit(to, method, fields, value, 0, &mut |_| true)
            .await
    }

    async fn submit(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        reserve: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<u64> {
        let method_id = tee_seller::method_id(method);
        let fuel = tee_market_api::message_fuel(method_id, &fields).max(reserve);
        let body = tee_seller::send_body(&to, method_id, value, fuel, &fields);
        let cost = tee_market_api::wallet_call_cost(value, fuel, &body[4..]);
        // W1, P13: one nonce order, `max(clock_ms, previous_nonce + 1)` over the buyer's clock,
        // which a chain read right before each nonce sets; nothing is sent before it is set.
        loop {
            // The policy cap does not cover native fees or accrued rent. Only a
            // funded transfer may take a nonce, including on retry.
            let order = method == "market.order";
            let short = || self.chain.send_shortfall(&self.address, cost, order);
            if self.answered(short).await?.is_some() {
                return None;
            }
            let newest = self.answered(|| self.chain.newest_block_time()).await?;
            self.clock.read(newest.checked_mul(1000)?);
            let key = self.signer().await?;
            // W1: do not hold up unrelated deals during funding and key reads.
            let mut last = self.nonce.lock().await;
            let nonce = wallet_nonce(*last, self.clock.now_ms()?).ok()?;
            if !allocated(nonce) {
                return None;
            }
            *last = nonce;
            *self.sent.lock().unwrap() = nonce;
            // A definitive native refusal had no effect; any other answer leaves the outcome to the
            // wallet's events.
            let result = self
                .chain
                .send_tracked(key.as_bytes(), nonce, &body[4..], |hash| {
                    self.handed(nonce, hash);
                    drop(last);
                })
                .await;
            if let Err(SendError::Refused(reason)) = &result {
                self.queued.lock().unwrap().remove(&nonce);
                if !tee_seller::retry_wallet_refusal(reason) {
                    return None;
                }
                self.chain.retry_block(nonce, reason).await;
                continue;
            }
            return self.keep(nonce, result).then_some(nonce);
        }
    }

    /// Drops the Wallet's key copy: nothing is signed after it.
    pub fn close(&self) {
        self.key.lock().unwrap().take();
    }
}

/// Repeats `read` once per block production time until it has an answer or the client is `closed`.
/// An answer that the wallet does not exist is one.
async fn until_answered<T, F>(
    period: std::time::Duration,
    read: impl Fn() -> F,
    closed: impl Fn() -> bool,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T, String>>,
{
    let mut told = false;
    while !closed() {
        match read().await {
            Ok(answer) => return Some(answer),
            Err(error)
                if ["missing wallet", "invalid wallet", "uninitialized wallet"]
                    .contains(&error.as_str()) =>
            {
                return None;
            }
            Err(error) if !told => {
                told = true;
                eprintln!("a send waits for the network, which gives no answer: {error}");
            }
            Err(_) => {}
        }
        tokio::time::sleep(period).await;
    }
    None
}

#[cfg(test)]
#[tokio::test]
async fn a_send_waits_for_a_read_without_an_answer() {
    use std::cell::Cell;
    let period = std::time::Duration::from_millis(1);
    for failures in [0, 1, 200] {
        let asked = Cell::new(0);
        let read = || {
            asked.set(asked.get() + 1);
            let answer = if asked.get() > failures {
                Ok(7)
            } else {
                Err("HTTP 502".to_owned())
            };
            async { answer }
        };
        assert_eq!(until_answered(period, read, || false).await, Some(7));
        assert_eq!(asked.get(), failures + 1);
        let closed = || asked.get() > failures;
        assert_eq!(until_answered(period, read, closed).await, None);
    }
    let missing = || async { Err::<(), _>("missing wallet".to_owned()) };
    assert_eq!(until_answered(period, missing, || false).await, None);
}

/// C12, W1: an event identity starts with the native inbound message hash. The newest
/// ingress nonce includes independent sends, while only original buyer sends, true in `sends`,
/// reach the buyer client.
fn observe_wallet_sends(
    events: &[Event],
    address: &[u8; 64],
    queued: &mut BTreeMap<u64, WalletSubmission>,
    sends: &mut BTreeMap<Vec<u8>, bool>,
) -> Option<u64> {
    let mut latest = None;
    for event in events {
        if !is_send(event, address) || sends.contains_key(&event.id) {
            continue;
        }
        let nonce = event.data["nonce"].as_u64();
        latest = latest.max(nonce);
        let original = nonce.filter(|nonce| {
            let submission = queued.get(nonce);
            submission.is_some_and(|sent| event.id.starts_with(&sent.message_hash))
        });
        if let Some(nonce) = original {
            queued.remove(&nonce);
        }
        sends.insert(event.id.clone(), original.is_some());
    }
    latest
}

fn is_send(event: &Event, address: &[u8; 64]) -> bool {
    event.source == *address && event.name == "tee.wallet.sent"
}

#[cfg(test)]
#[test]
fn a_foreign_send_at_the_same_nonce_cannot_charge_the_buyer() {
    let address = [7; 64];
    let wallet_send = |hash: [u8; 32], nonce| Event {
        chain_order: String::new(),
        id: [hash.as_slice(), &[0; 4]].concat(),
        source: address,
        name: "tee.wallet.sent".into(),
        data: serde_json::json!({"nonce":nonce,"value":"30"}),
        block_time: 1,
    };
    let foreign = wallet_send([3; 32], 1);
    let own = wallet_send([2; 32], 2);
    let events = [foreign.clone(), own.clone()];
    let mut queued = BTreeMap::from([
        (
            1,
            WalletSubmission {
                message_hash: [1; 32],
                node: Some("node".into()),
            },
        ),
        (
            2,
            WalletSubmission {
                message_hash: [2; 32],
                node: None,
            },
        ),
    ]);

    let mut sends = BTreeMap::new();
    let latest = observe_wallet_sends(&events, &address, &mut queued, &mut sends);
    assert_eq!(latest, Some(2));
    let read = BTreeMap::from([(foreign.id, false), (own.id, true)]);
    assert_eq!(sends, read);
    assert!(queued.contains_key(&1));
    assert!(!queued.contains_key(&2));
    // The same sends read again are the ones already known.
    let latest = observe_wallet_sends(&events, &address, &mut queued, &mut sends);
    assert_eq!(latest, None);
    assert_eq!(sends, read);

    // A different program overtakes an outstanding order. Its event moves
    // the proof trigger, but neither a payment nor permission to retry follows.
    let later = wallet_send([9; 32], 3);
    let latest = observe_wallet_sends(
        std::slice::from_ref(&later),
        &address,
        &mut queued,
        &mut sends,
    );
    assert_eq!(latest, Some(3));
    assert_eq!(sends.get(&later.id), Some(&false));
    assert!(queued.contains_key(&1));
}

#[async_trait]
impl Wallet for NetworkWallet {
    fn signer_status(&self) -> Option<String> {
        self.signer_status.lock().unwrap().clone()
    }
    /// K1: the buyer client observes an already deployed Wallet.
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        match self.send_nonce(to, method, fields, value).await {
            Some(nonce) => Sent::Unknown(Some(nonce)),
            None => Sent::Refused,
        }
    }
    async fn send_allocated(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        match self.submit(to, method, fields, value, 0, allocated).await {
            Some(nonce) => Sent::Unknown(Some(nonce)),
            None => Sent::Refused,
        }
    }
    async fn send_funded(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        match self
            .submit(to, method, fields, value, fuel, allocated)
            .await
        {
            Some(nonce) => Sent::Unknown(Some(nonce)),
            None => Sent::Refused,
        }
    }

    fn allocates(&self) -> bool {
        true
    }
    async fn funds(&self, account: [u8; 64]) -> Option<(u128, u128)> {
        let (account, rent) = self.chain.account_rent(&account).await.ok()?;
        match account {
            Account::Initialized { shell } => Some((shell, rent?.due)),
            _ => None,
        }
    }
    async fn active_funds(&self, account: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        self.chain.active_balance(account).await
    }
    async fn close_funding(&self, stream: [u8; 64], now: u64) -> Option<u128> {
        self.chain.close_funding(stream, now).await
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        match self.chain.account(&account).await.ok()? {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }
    async fn order_shortfall(
        &self,
        value: u128,
        fuel: u128,
        fields: &[u8],
    ) -> Option<(u128, u128)> {
        let body = tee_seller::send_body(
            &self.address,
            tee_seller::method_id("market.order"),
            value,
            fuel,
            fields,
        );
        let cost = tee_market_api::wallet_call_cost(value, fuel, &body[4..]);
        self.chain
            .send_shortfall(&self.address, cost, true)
            .await
            .ok()?
    }
    async fn shortfall(&self, value: u128) -> Option<(u128, u128)> {
        self.chain
            .transfer_shortfall(&self.address, value, true)
            .await
            .ok()?
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.event_view().await.unwrap_or_default()
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        let update = self.chain.next_spending_events(&self.address).await.ok()?;
        self.chain.read_verifiers(&update.events).await;
        if self.key.lock().unwrap().is_some() {
            let _ = self.read_signer().await;
            let _ = self.ready_for_work().await;
        }
        let now = {
            let mut now = self.now.lock().unwrap();
            *now = (*now).max(update.block_time_ms / 1000);
            *now
        };
        self.clock.read(update.block_time_ms);
        let mut events = update.events;
        let unread = |event: &Event| {
            is_send(event, &self.address) && !self.sends.lock().unwrap().contains_key(&event.id)
        };
        if events.iter().any(unread) {
            // A simultaneous send records its original hash before this read can observe it.
            let mut last = self.nonce.lock().await;
            if let Some(read) = observe_wallet_sends(
                &events,
                &self.address,
                &mut self.queued.lock().unwrap(),
                &mut self.sends.lock().unwrap(),
            ) {
                *last = (*last).max(read);
                let mut sent = self.sent.lock().unwrap();
                *sent = (*sent).max(read);
            }
        }
        {
            let sends = self.sends.lock().unwrap();
            events.retain(|event| sends.get(&event.id) != Some(&false));
        }
        Some((events, now))
    }

    async fn open_reports(&self, view: &mut crate::View) {
        open_reports(&mut self.reports.lock().unwrap(), &mut view.events);
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        Some(self.chain.network_id())
    }
    fn verifier_code(&self, package: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.chain.verifier_code(package)
    }
    fn waiting_for_effect(&self, waiting: bool) {
        Chain::waiting_for_effect(&*self.chain, waiting)
    }
    fn follow(&self, account: [u8; 64]) {
        self.chain.follow(account)
    }
    fn follow_book(&self, book: [u8; 64]) {
        Chain::follow_book(&*self.chain, book)
    }
    fn unserved(&self, book: [u8; 64]) -> bool {
        self.chain.unserved(&book).is_some()
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.chain.account_data(&account).await.ok()?
    }
    async fn opening_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.chain.opening_data(&account).await.ok()?
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let name = Some(tee_seller::daughter_chain::ACCOUNT_INIT);
        let (events, _) = self.chain.events(Some(&stream), name, None).await.ok()?;
        let owner = book[32..].try_into().ok()?;
        let (package, hash) = events
            .iter()
            .find_map(|event| stream_package(event, &owner, counter))?;
        let init = ExtendedStream::committed_init(&self.opening_data(stream).await?)?;
        (tee_market_api::blake3::hash(&init) == hash).then_some((package, init))
    }

    async fn not_consumed(&self, nonce: u64, to: [u8; 64]) -> bool {
        let queued = self.queued.lock().unwrap().get(&nonce).cloned();
        if let Some(WalletSubmission {
            message_hash,
            node: Some(node),
        }) = queued
        {
            let hash = hex::encode(message_hash);
            if self.chain.message_status(&node, &hash).await.is_some() {
                return true;
            }
        }
        // P19: the chain itself is asked only after a later nonce or past the message's end.
        let expired = *self.now.lock().unwrap() > tee_seller::expire_at(nonce);
        (expired || *self.sent.lock().unwrap() > nonce)
            && self.chain.never_ran(&self.address, nonce, &to).await == Ok(true)
    }
    fn admission_ready(&self) -> bool {
        self.chain.admission_ready()
    }
    async fn reserve(&self, count: u64) -> Option<(u64, u128)> {
        let newest = self.answered(|| self.chain.newest_block_time()).await?;
        self.clock.read(newest.checked_mul(1000)?);
        let mut last = self.nonce.lock().await;
        let first = wallet_nonce(*last, self.clock.now_ms()?).ok()?;
        *last = first.checked_add(count.checked_sub(1)?)?;
        Some((first, tee_market_api::FUEL))
    }
    async fn send_at(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> bool {
        self.submit_reserved(nonce, to, method, fields, value)
            .await
            .unwrap_or(false)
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
        // W7: check before a fresh or restored business order. The nonce transport also serves
        // close and top-up calls on deals the Wallet already has.
        if self.answered(|| self.ready_for_work()).await != Some(true) {
            return Some(Sent::Refused);
        }
        let nonce = match reserved {
            Some(nonce) => self
                .send_reserved(nonce, book, "market.order", fields, value, fuel)
                .await?
                .then_some(nonce),
            None => {
                self.submit(book, "market.order", fields, value, fuel, allocated)
                    .await
            }
        };
        Some(nonce.map_or(Sent::Refused, |n| Sent::Unknown(Some(n))))
    }

    async fn submit_funded(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
    ) -> Option<bool> {
        self.send_reserved(nonce, to, method, fields, value, fuel)
            .await
    }
    async fn submit_reserved(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> Option<bool> {
        self.send_reserved(nonce, to, method, fields, value, 0)
            .await
    }
}

impl NetworkWallet {
    async fn send_reserved(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        reserve: u128,
    ) -> Option<bool> {
        let method_id = tee_seller::method_id(method);
        let fuel = tee_market_api::message_fuel(method_id, &fields).max(reserve);
        let body = tee_seller::send_body(&to, method_id, value, fuel, &fields);
        let cost = tee_market_api::wallet_call_cost(value, fuel, &body[4..]);
        if self
            .answered(|| {
                self.chain
                    .send_shortfall(&self.address, cost, method == "market.order")
            })
            .await?
            .is_some()
        {
            return Some(false);
        }
        let Some(key) = self.signer().await else {
            return Some(false);
        };
        let serial = self.nonce.lock().await;
        {
            let mut sent = self.sent.lock().unwrap();
            if *sent >= nonce {
                return Some(false);
            }
            *sent = nonce;
        }
        let result = self
            .chain
            .send_tracked(key.as_bytes(), nonce, &body[4..], |hash| {
                self.handed(nonce, hash);
                drop(serial);
            })
            .await;
        if let Err(SendError::Refused(reason)) = &result {
            self.queued.lock().unwrap().remove(&nonce);
            if !tee_seller::retry_wallet_refusal(reason) {
                return Some(false);
            }
            self.chain.retry_block(nonce, reason).await;
            return None;
        }
        Some(self.keep(nonce, result))
    }
}

/// The recorded `avm.account.init` of a deploy on the network, as a Stream's.
#[cfg(test)]
#[test]
fn a_stream_opening_uses_the_package_owner_and_counter_of_its_init_event() {
    let row = include_str!("../../tee-seller/tests/fixtures/shellnet-events/row1.json");
    let mut event: tee_seller::avm_events::Event = serde_json::from_str(row).unwrap();
    let value = |event: &tee_seller::avm_events::Event, name: &str| {
        let field = event.fields.iter().find(|field| field.name == name);
        hex::decode(field.unwrap().value.as_deref().unwrap()).unwrap()
    };
    let owner: [u8; 32] = value(&event, "owner").try_into().unwrap();
    // The recorded deploy has the salt 01, a Stream the eight bytes of its counter.
    assert_eq!(stream_package(&event, &owner, 1), None);
    let salt = event.fields.iter_mut().find(|field| field.name == "salt");
    salt.unwrap().value = Some(hex::encode(1u64.to_le_bytes()));
    let expected = (
        value(&event, "package").try_into().unwrap(),
        value(&event, "init_data_hash").try_into().unwrap(),
    );
    assert_eq!(stream_package(&event, &owner, 1), Some(expected));
    assert_eq!(stream_package(&event, &[8; 32], 1), None);
    assert_eq!(stream_package(&event, &owner, 2), None);
    event.kind = "INTERNAL".into();
    assert_eq!(stream_package(&event, &owner, 1), None);
}

/// B6: each `tee.request.closed` of `events` as its rows (`results`), which `reports` keeps by the
/// event; one whose deal is not in the events stays as it is.
pub(crate) fn open_reports(reports: &mut BTreeMap<Vec<u8>, Vec<Event>>, events: &mut Vec<Event>) {
    let mut batch = Vec::new();
    let unread =
        |event: &Event| event.name == "tee.request.closed" && !reports.contains_key(&event.id);
    if events.iter().any(unread) {
        // B6: the S1 terms and the rates of each deal of the events.
        let mut deals = BTreeMap::new();
        let frozen = crate::View {
            events: events
                .iter()
                .filter(|e| e.name == "tee.stream.rates")
                .cloned()
                .collect(),
            now: 0,
        };
        let mut rates = BTreeMap::new();
        for event in events.iter() {
            if let Some(terms) = crate::opened_terms(event.source, event) {
                deals.insert((event.source, terms[..64].to_vec()), terms);
            } else if event.name == "tee.stream.rates" {
                let deal = (event.source, crate::field(&event.data, "stream"));
                if let Ok(stream) = deal.1.as_slice().try_into() {
                    if let std::collections::btree_map::Entry::Vacant(slot) = rates.entry(deal) {
                        if let Some(list) = frozen.rates(event.source, stream) {
                            slot.insert(list);
                        }
                    }
                }
            }
        }
        for event in events.iter().filter(|event| unread(event)) {
            let deal = (event.source, crate::field(&event.data, "stream"));
            let rows = deals.get(&deal).and_then(|terms| {
                (crate::field(&event.data, "seller_wallet") == terms[64..128]).then_some(())?;
                let commission_bp = u32::try_from(crate::number(terms, 320)).ok()?;
                results(event, rates.get(&deal)?, commission_bp)
            });
            batch.extend(rows.map(|rows| (event.id.clone(), rows)));
        }
    }
    reports.extend(batch);
    let mut opened = Vec::with_capacity(events.len());
    for event in std::mem::take(events) {
        match reports.get(&event.id) {
            Some(rows) => opened.extend(rows.iter().cloned()),
            None => opened.push(event),
        }
    }
    *events = opened;
}

/// B6, C1, C10: the rows of a `tee.request.closed`, which the Book took from the deal's Stream, as
/// request observations of a deal with these frozen terms. All rows inherit the Book publication
/// time.
pub(crate) fn results(event: &Event, rates: &Rates, commission_bp: u32) -> Option<Vec<Event>> {
    use serde_json::json;
    use tee_market_api::Encode;
    let data = &event.data;
    let list = tee_seller::report_rows(data)?;
    let total = data["amount"].as_str()?.parse().ok()?;
    let commission = data["commission"].as_str()?.parse().ok()?;
    let payments = list.allocate(rates, commission_bp, total, commission)?;
    let mut results = Vec::with_capacity(payments.len());
    for (position, (row, (amount, cut))) in list.rows.into_iter().zip(payments).enumerate() {
        let [input, cached, output] = rates.tokens(&row.usage);
        let written = |kind: u8| {
            let lines = &rates.lines;
            let of = |used: &&LineCount| lines[usize::from(used.line)].kind == kind;
            let counts = row.usage.iter().filter(of);
            counts.map(|used| u64::from(used.count)).sum::<u64>()
        };
        let mut id = event.id.clone();
        id.extend(row.n.to_le_bytes());
        results.push(Event {
            chain_order: String::new(),
            source:event.source, block_time:event.block_time, id,
            name:event.name.clone(),
            data:json!({
                "stream":data["stream"],"seller_wallet":data["seller_wallet"],"report_hash":data["report_hash"],"position":position,
                "signed_usage":hex::encode(&row.to_bytes()[8..]),
                "n":row.n,"status":row.status,"code":row.code,
                "counts":prices::pairs(&row.usage),"tokens":rates.method() == Some(0),"input":input,"cached":cached,"output":output,
                "write_short":written(2),"write_long":written(3),
                "first_token_ms":row.first_token_ms,"generation_ms":row.generation_ms,
                "amount":amount.to_string(),"commission":cut.to_string()
            })
        });
    }
    Some(results)
}
