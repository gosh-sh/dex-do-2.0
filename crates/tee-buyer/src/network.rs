//! W1, X1: the buyer Wallet on the network, the native transport of the buyer client in
//! production. Its sends are external messages signed with the Wallet key, its events and
//! account reads are the network's authenticated reading.

use crate::{Sent, Wallet};
use async_trait::async_trait;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};
use tee_seller::{
    network::{Account, NetworkChain},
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
/// its events are the network's proven reading.
pub struct NetworkWallet {
    chain: std::sync::Arc<NetworkChain>,
    /// The hex of the Wallet's seed; none once closed.
    key: Mutex<Option<Zeroizing<String>>>,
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
    /// C11: the retained observations with this Wallet's sends and opened sells.
    seen: Mutex<Vec<Event>>,
    /// The identities processed from the chain's retained observations.
    ids: Mutex<BTreeSet<Vec<u8>>>,
    /// C1: separate proof cursors for Books whose linked sell was initially unavailable.
    sell_proofs: Mutex<BTreeMap<[u8; 64], Option<String>>>,
}

#[derive(Clone)]
struct WalletSubmission {
    message_hash: [u8; 32],
    node: Option<String>,
}

impl NetworkWallet {
    pub fn new(chain: std::sync::Arc<NetworkChain>, seed: &[u8; 32], address: [u8; 64]) -> Self {
        Self {
            chain,
            key: Mutex::new(Some(Zeroizing::new(hex::encode(seed)))),
            address,
            nonce: tokio::sync::Mutex::new(0),
            sent: Mutex::new(0),
            clock: ChainClock::default(),
            now: Mutex::new(0),
            queued: Mutex::new(BTreeMap::new()),
            seen: Mutex::new(Vec::new()),
            ids: Mutex::default(),
            sell_proofs: Mutex::default(),
        }
    }

    /// P19: keeps the hash and the node of a message that may still run; false on a refusal.
    fn keep(&self, nonce: u64, result: Result<(), SendError>) -> bool {
        match result {
            Err(SendError::Refused(_)) => false,
            Err(SendError::Unknown {
                message_hash: Some(hash),
                node,
            }) => {
                let mut original = [0; 32];
                if hex::decode_to_slice(hash, &mut original).is_ok() {
                    self.queued.lock().unwrap().insert(
                        nonce,
                        WalletSubmission {
                            message_hash: original,
                            node,
                        },
                    );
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
        self.submit(to, method, fields, value, &mut |_| true).await
    }

    async fn submit(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<u64> {
        let fuel = u128::from(self.chain.fuel_fee_shells());
        let body = tee_seller::send_body(&to, tee_seller::method_id(method), value, fuel, &fields);
        // W1, P13: one nonce order, `max(clock_ms, previous_nonce + 1)` over the buyer's clock,
        // which a chain read right before each nonce sets; nothing is sent before it is set.
        let mut last = self.nonce.lock().await;
        let newest = self.chain.newest_block_time().await.ok()?;
        self.clock.read(newest.checked_mul(1000)?);
        let nonce = wallet_nonce(*last, self.clock.now_ms()?).ok()?;
        let key = self.key.lock().unwrap().clone()?;
        if !allocated(nonce) {
            return None;
        }
        *last = nonce;
        *self.sent.lock().unwrap() = nonce;
        // A definitive native refusal had no effect; any other answer leaves the outcome to the
        // wallet's events.
        let result = self.chain.send(key.as_bytes(), nonce, &body[4..]).await;
        self.keep(nonce, result).then_some(nonce)
    }

    async fn recover_sells(&self) {
        let missing: BTreeMap<_, _> = {
            let seen = self.seen.lock().unwrap();
            let cursors = self.sell_proofs.lock().unwrap();
            seen.iter()
                .filter(|event| event.name == "tee.offer.stored" && event.data["input"].is_null())
                .map(|event| (event.source, cursors.get(&event.source).cloned().flatten()))
                .collect()
        };
        for (book, cursor) in missing {
            let Ok((proved, after)) = self
                .chain
                .proved_events(&book, Some("tee.offer.stored"), cursor)
                .await
            else {
                continue;
            };
            let inputs: BTreeMap<_, _> = proved
                .into_iter()
                .filter_map(|(event, input)| {
                    let id = [input.hash.as_slice(), &event.seq.to_be_bytes()].concat();
                    (input.method_id == tee_seller::method_id("market.sell"))
                        .then_some((id, input.body))
                })
                .collect();
            for event in self
                .seen
                .lock()
                .unwrap()
                .iter_mut()
                .filter(|event| event.source == book)
            {
                if let Some(input) = inputs.get(&event.id) {
                    event.data["input"] = serde_json::json!(hex::encode(input));
                }
            }
            self.sell_proofs.lock().unwrap().insert(book, after);
        }
    }

    /// Drops the Wallet's key copy: nothing is signed after it.
    pub fn close(&self) {
        self.key.lock().unwrap().take();
    }
}

/// C12, W1: a proved event identity starts with the native inbound message hash. The newest
/// ingress nonce includes independent sends, while only original buyer sends reach the buyer
/// client.
fn observe_wallet_sends(
    events: &mut Vec<Event>,
    address: &[u8; 64],
    queued: &mut BTreeMap<u64, WalletSubmission>,
    ids: &mut BTreeSet<Vec<u8>>,
) -> Option<u64> {
    let mut latest = None;
    events.retain(|event| {
        if event.source != *address || event.name != "tee.wallet.sent" {
            return true;
        }
        let Some(nonce) = event.data["nonce"].as_u64() else {
            ids.insert(event.id.clone());
            return false;
        };
        latest = latest.max(Some(nonce));
        let matched = queued
            .get(&nonce)
            .is_some_and(|submission| event.id.starts_with(&submission.message_hash));
        if matched {
            queued.remove(&nonce);
        } else {
            ids.insert(event.id.clone());
        }
        matched
    });
    latest
}

#[cfg(test)]
#[test]
fn a_foreign_send_at_the_same_nonce_cannot_charge_the_buyer() {
    let address = [7; 64];
    let wallet_send = |hash: [u8; 32], nonce| Event {
        id: [hash.as_slice(), &[0; 4]].concat(),
        source: address,
        name: "tee.wallet.sent".into(),
        data: serde_json::json!({"nonce":nonce,"value":"30"}),
        block_time: 1,
    };
    let foreign = wallet_send([3; 32], 1);
    let own = wallet_send([2; 32], 2);
    let mut events = vec![foreign, own.clone()];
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

    assert_eq!(
        observe_wallet_sends(&mut events, &address, &mut queued, &mut BTreeSet::new()),
        Some(2)
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, own.id);
    assert!(queued.contains_key(&1));
    assert!(!queued.contains_key(&2));
}

#[async_trait]
impl Wallet for NetworkWallet {
    /// K1: the owner deploys the buyer Wallet; the buyer client never does.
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
        match self.submit(to, method, fields, value, allocated).await {
            Some(nonce) => Sent::Unknown(Some(nonce)),
            None => Sent::Refused,
        }
    }
    fn allocates(&self) -> bool {
        true
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        match self.chain.account(&account).await.ok()? {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        if let Some(view) = self.event_view().await {
            view
        } else {
            (self.seen.lock().unwrap().clone(), *self.now.lock().unwrap())
        }
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        let update = self.chain.next_spending_events(&self.address).await.ok()?;
        let now = {
            let mut now = self.now.lock().unwrap();
            *now = (*now).max(update.block_time_ms / 1000);
            *now
        };
        self.clock.read(update.block_time_ms);
        let mut events = update.events;
        {
            let ids = self.ids.lock().unwrap();
            events.retain(|event| !ids.contains(&event.id));
        }
        let sends = events
            .iter()
            .any(|event| event.source == self.address && event.name == "tee.wallet.sent");
        // C1: each event once, so that a row read again is not counted twice.
        {
            // A simultaneous send records its original hash before this read can observe it.
            let last = if sends {
                Some(self.nonce.lock().await)
            } else {
                None
            };
            let mut seen = self.seen.lock().unwrap();
            let mut ids = self.ids.lock().unwrap();
            if let Some(mut last) = last {
                events.retain(|event| !ids.contains(&event.id));
                if let Some(read) = observe_wallet_sends(
                    &mut events,
                    &self.address,
                    &mut self.queued.lock().unwrap(),
                    &mut ids,
                ) {
                    *last = (*last).max(read);
                    let mut sent = self.sent.lock().unwrap();
                    *sent = (*sent).max(read);
                }
            }
            seen.extend(
                events
                    .into_iter()
                    .filter(|event| ids.insert(event.id.clone())),
            );
        }
        self.recover_sells().await;
        Some((self.seen.lock().unwrap().clone(), now))
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        self.chain.network_id()
    }
    fn follow(&self, account: [u8; 64]) {
        self.chain.follow(account)
    }
    fn follow_book(&self, book: [u8; 64]) {
        Chain::follow_book(&*self.chain, book)
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.chain.account_data(&account).await.ok()?
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let (fundings, _) = self
            .chain
            .proved_events(&stream, Some("tee.stream.funded"), None)
            .await
            .ok()?;
        let source = (book[..32].try_into().ok()?, book[32..].try_into().ok()?);
        let destination = (stream[..32].try_into().ok()?, stream[32..].try_into().ok()?);
        fundings.into_iter().find_map(|(_, input)| {
            if input.deploy && input.source == Some(source) && input.destination == destination {
                stream_envelope(&input.body, &source.1, counter)
            } else {
                None
            }
        })
    }

    async fn not_consumed(&self, nonce: u64) -> bool {
        let Some(WalletSubmission {
            message_hash,
            node: Some(node),
        }) = self.queued.lock().unwrap().get(&nonce).cloned()
        else {
            return false;
        };
        self.chain
            .message_status(&node, &hex::encode(message_hash))
            .await
            .is_some()
    }
    async fn reserve(&self, count: u64) -> Option<(u64, u128)> {
        let mut last = self.nonce.lock().await;
        let newest = self.chain.newest_block_time().await.ok()?;
        self.clock.read(newest.checked_mul(1000)?);
        let first = wallet_nonce(*last, self.clock.now_ms()?).ok()?;
        *last = first.checked_add(count.checked_sub(1)?)?;
        Some((first, u128::from(self.chain.fuel_fee_shells())))
    }
    async fn send_at(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> bool {
        let fuel = u128::from(self.chain.fuel_fee_shells());
        let body = tee_seller::send_body(&to, tee_seller::method_id(method), value, fuel, &fields);
        let _serial = self.nonce.lock().await;
        let Some(key) = self.key.lock().unwrap().clone() else {
            return false;
        };
        {
            let mut sent = self.sent.lock().unwrap();
            if *sent >= nonce {
                return false;
            }
            *sent = nonce;
        }
        let result = self.chain.send(key.as_bytes(), nonce, &body[4..]).await;
        self.keep(nonce, result)
    }
}

// The proven Stream Init uses the Book's K1 deploy envelope and its exact original salt.
fn stream_envelope(body: &[u8], owner: &[u8; 32], counter: u64) -> Option<([u8; 32], Vec<u8>)> {
    use tee_market_api::{blake3, k1};
    let (header, bytes) = body.split_at_checked(k1::DEPLOY_HEADER_BYTES)?;
    let salt_len = u16::from_le_bytes(header[266..268].try_into().ok()?);
    let init_len = u32::from_le_bytes(header[268..272].try_into().ok()?);
    let (salt, init) = bytes.split_at_checked(usize::from(salt_len))?;
    let code = k1::child_code(
        &header[72..104].try_into().ok()?,
        &header[104..136].try_into().ok()?,
    );
    (header[..4] == *b"ACDP"
        && header[8..40] == code.selected_code_id
        && header[40..72] == code.package_id
        && header[136..168] == *owner
        && header[168..200] == blake3::hash(init)
        && salt == counter.to_le_bytes()
        && usize::try_from(init_len).ok() == Some(init.len()))
    .then(|| (code.package_id, init.to_vec()))
}

#[cfg(test)]
#[test]
fn an_init_opening_uses_the_package_owner_and_counter_from_the_native_envelope() {
    use tee_market_api::k1;
    let code = k1::child_code(&[2; 32], &[3; 32]);
    let owner = [7; 32];
    let init = [9; 32];
    let mut body = k1::deploy_envelope(&code, &owner, &1u64.to_le_bytes(), &init);
    assert_eq!(
        stream_envelope(&body, &owner, 1),
        Some((code.package_id, init.to_vec()))
    );
    assert!(stream_envelope(&body, &[8; 32], 1).is_none());
    assert!(stream_envelope(&body, &owner, 2).is_none());
    body[k1::DEPLOY_HEADER_BYTES + 8] ^= 1;
    assert!(stream_envelope(&body, &owner, 1).is_none());
}
