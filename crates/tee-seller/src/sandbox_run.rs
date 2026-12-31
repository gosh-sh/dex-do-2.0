//! GOSH Sandbox §§1-5: the seller program's run of the funded orders whose Terms select this
//! seller, from the verified `tee.sandbox.order_created` through its daughter's measured delivery
//! to the actual cleanup that frees its local slot. An order that selects another seller is never
//! provisioned.
//!
//! One [`Lifecycle::step`] reads the new verified orders and each watched order's own verified
//! events (§§2, 5), then advances every rental by at most one expensive action. T §10.12
//! keeps the signed Assignment in protected seller state until delivery or close. After a restart
//! the slots are reconstructed from verified chain history and authenticated hosting state (§1). A paid or expensive action is repeated
//! only after its proven refusal; an unknown outcome never starts a second one (§§1-3, P19).
#![forbid(unsafe_code)]

use crate::daughter::{self, Appraiser, Authorization, BootScope};
use crate::daughter_chain::Lineage;
use crate::sandbox::{
    self, AssignmentData, Event, Expected, Outcome, Registered, Rent, Skip, Slots, Stage,
    VerifiedOrder,
};
use crate::state::EXTERNAL_EXPIRE_S;
use crate::WalletCall;
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use futures_util::{stream::FuturesUnordered, StreamExt};
use rand_core::{OsRng, RngCore};
use sandbox_records::canon::{self, Origin, Reader};
use sandbox_records::sbc3::{self, STAGE_SESSION};
use sandbox_records::{
    AppraisalView, Assignment, AttestationOpening, Boot, BootKey, Checkpoint, DaughterManifest,
    Decision, Delivery, DeliveryEvidence, LeaseDelivered, ModuleEvidence, NetworkRelease,
    OrderInit, Placement, Record, SandboxConfigure, SandboxReleaseDaughter, Session, A64,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

/// M global error codes: `not_active`.
const NOT_ACTIVE: u64 = 1003;
/// M global error codes: `bad_cert`.
const BAD_CERT: u64 = 1401;
/// W1, P19: the original send's outcome and native identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub outcome: Outcome,
    pub nonce: Option<u64>,
    /// The accepting node and the original message hash, when the SDK returned them.
    pub status: Option<(String, String)>,
}

impl Submission {
    /// W1, P19: the result of one wallet call with this ingress nonce; only a node's refusal, or
    /// nothing sent, is a refusal.
    pub fn of(nonce: u64, sent: Result<(), crate::SendError>) -> Self {
        let (outcome, status) = match sent {
            Ok(()) => (Outcome::Accepted, None),
            Err(crate::SendError::Unknown { message_hash, node }) => {
                (Outcome::Unknown, node.zip(message_hash))
            }
            Err(crate::SendError::Refused(_)) => (Outcome::Refused, None),
        };
        Submission {
            outcome,
            nonce: Some(nonce),
            status,
        }
    }
}

/// M 3.1: the answers that the run waits for, by what it asks. Each writes one line to the log when
/// it is missing, or missing for another reason, and one when it came.
#[derive(Default)]
pub(crate) struct Waits(std::sync::Mutex<BTreeMap<String, (String, Instant)>>);

impl Waits {
    pub(crate) fn note<T>(&self, what: &str, answer: Result<T, String>) -> Result<T, String> {
        let mut waits = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let line = |state: &str, error: &str, since: Instant| {
            let waited_s = since.elapsed().as_secs();
            println!(
                "{}",
                serde_json::json!({state:{"for":what,"error":error,"waited_s":waited_s}})
            );
        };
        match &answer {
            Ok(_) => {
                if let Some((error, since)) = waits.remove(what) {
                    line("answered", &error, since);
                }
            }
            Err(error) => {
                let known = waits.get(what);
                if known.is_none_or(|(before, _)| before != error) {
                    let since = known.map_or_else(Instant::now, |(_, since)| *since);
                    line("waits", error, since);
                    waits.insert(what.to_owned(), (error.clone(), since));
                }
            }
        }
        answer
    }
}

/// The chain and the measured signer, as the seller program reaches them.
#[async_trait]
pub trait Market: Send + Sync {
    /// T §10.12: the seller's pending signed requests and the protected write barrier.
    fn assignments(&self) -> &Assignments;
    async fn save_assignments(&self) -> bool;

    /// §2: the verified created orders after `after` and the cursor after the last row; a failed
    /// read keeps the caller's cursor.
    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<VerifiedOrder>, Option<String>), String>;
    /// §§2, 5: the order's own proved events after `after` and the cursor after the last row.
    async fn order_events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String>;
    /// M G11, §5: the seller wallet `wallet`'s proved `tee.call.failed` events after `after` and
    /// the cursor after the last row; a failed read keeps the caller's cursor.
    async fn call_failures(
        &self,
        wallet: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String>;
    /// §1, Security Protocol (ServiceInit): the seller's service `service`'s proved
    /// `tee.sandbox.configured` events after `after` and the cursor after the last row; a failed
    /// read keeps the caller's cursor.
    async fn configured(
        &self,
        service: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String>;
    /// W1, P19: one call of the seller wallet, its outcome and, once the call went out, its W1
    /// ingress nonce (M G11).
    async fn send(&self, call: WalletCall) -> Submission;
    async fn send_with_fuel(&self, call: WalletCall, _fuel: u128) -> Submission {
        self.send(call).await
    }
    /// P19: the original message left its accepting node's queue without being consumed.
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        false
    }
    /// S8.2: wallet history from order creation through the expiry of the previous run.
    async fn funded_before(&self, wallet: &A64, to: &A64, since: u64) -> Result<bool, String>;
    /// W1, P19: whether the wallet `wallet` executed the `call`, its nonce and its account, by its
    /// proved `tee.wallet.sent`: `false` once it executed a later nonce and never this one, or this
    /// one for another account. AVM takes a nonce only above the last one, so that call has no
    /// effect and never will. `None` before either. `from`, about the time of the send, only
    /// shortens the read.
    async fn executed(
        &self,
        wallet: &A64,
        call: (u64, &A64),
        from: u64,
    ) -> Result<Option<bool>, String>;
    /// S8.4: the storage rent state of `account` in its current state at the network's node; `None`
    /// without an account.
    async fn rent(&self, account: &A64) -> Result<Option<Rent>, String>;
    /// §2, step 3, X1: the SHELL balance and the storage rent state of the order contract `order`
    /// in its current state; `None` without the contract.
    async fn funds(&self, order: &A64) -> Result<Option<(u128, Rent)>, String>;
    /// M P13: the time of the chain's newest block in seconds, which no guest clock ahead moves.
    async fn newest_block_time(&self) -> Result<u64, String>;
    /// Interfaces §4.1: `POST /v1/sandbox/sign` on the measured parent's tool socket; the exact
    /// response body of a success.
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>>;
    /// The chain time the seller program keeps, in seconds (P13).
    fn now_s(&self) -> u64;
    /// The network's block production time, `time_to_produce_block_millis` (M 3.1).
    fn block_production(&self) -> Duration;
    /// Security Protocol S4: the exact W4 registration serialization (113 bytes) of the seller
    /// wallet's proved current `tee.registration_v2`, and the block of that event; `None` without
    /// one.
    async fn registration(&self, wallet: &A64) -> Option<Registered>;
    /// Interfaces §4.3 buyer_wallet_init, Security Protocol S8.2: the VM's successful Init of
    /// the canonical K1 inference wallet of `key` from its keyless external deploy
    /// (`daughter_chain::buyer_wallet_init`); `None` without it.
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<Checkpoint>;
    /// K4: current proved Nitro epoch, or None without a complete opening.
    async fn current_nitro_epoch(&self) -> Option<u64>;
    /// Extensions X12, T §22 mode 1: the module operator's newest proved recheck of the delivery
    /// `lineage` at `placement` for the replacement Boot `boot_sha256`
    /// (`daughter_chain::rechecked`): its checkpoint and the machine's hardware; `None`
    /// without one.
    async fn module_recheck(
        &self,
        _placement: &Placement,
        _lineage: &Lineage,
        _boot_sha256: &[u8; 32],
    ) -> Option<(Checkpoint, [u8; 32])> {
        None
    }
}

/// The rental of one verified order (§3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rental {
    pub order: VerifiedOrder,
    /// §3: SHA-256(ASCII gosh-sandbox/candidate || 00 || network || order || seller wallet), the
    /// label of the direct VLEK create.
    pub identity: [u8; 32],
}

/// An authenticated placement of a rental daughter and its canonical Origin (§§3-4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    pub placement: Placement,
    pub endpoint: Origin,
    /// The module route's authenticated K3, R7 and V12 lineage once R7 recorded the module
    /// delivery; always `None` on the direct VLEK route.
    pub lineage: Option<Lineage>,
}

/// One TLS connection to a rental daughter's supervisor (Interfaces §4.2).
#[async_trait]
pub trait Connection: Send {
    /// SHA-256 of the actual leaf SPKI of this connection.
    fn spki_sha256(&self) -> [u8; 32];
    /// The exact body of a successful `POST` of `body` to `path`; `None` without one, which says
    /// nothing about the rental.
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>>;
    /// Whether this connection still takes a request, also after one without a success.
    fn is_open(&self) -> bool;
}

/// What the hosting route knows of a rental (§§1, 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// No provisioning attempt of the rental and no resource.
    None,
    /// An accepted or unknown provisioning attempt that has no placement yet and can still
    /// produce a resource (§3 "An empty listing while that operation can still produce a
    /// resource leaves capacity charged").
    Attempt,
    /// A call of an earlier run can still be executed and then be the rental's attempt (P19).
    Unresolved,
    /// An attempt whose daughter release retired before R7 recorded a delivery: the original
    /// wallet may request its undelivered disposition, also while the order is pending (M D5).
    Retired,
    /// The last attempt failed with this reason and no further one follows (M D4): disposed of
    /// like `Retired`.
    Failed(String),
    Placed(Box<Placed>),
}

/// The seller's hosting route: the direct VLEK provider or the module route (§3).
#[async_trait]
pub trait Hosting: Send + Sync {
    /// §§1, 3: the rental's attempt or placement recovered from authenticated hosting and
    /// chain state, before a create and after a restart or an unknown outcome.
    async fn find(&self, rental: &Rental) -> Result<Found, String>;
    /// §3: the one provisioning attempt of the rental: the labelled direct create, or the
    /// funded ordering wallet's R2 `daughter_order`.
    async fn provision(&self, rental: &Rental) -> Outcome;
    /// §3, Interfaces §4.2: the original allocation authority's signature over H(Assignment)
    /// (the direct renter's assignment key or the seller mining wallet's key).
    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]>;
    /// §5, Security Protocol S8.3: stops the exact rental with its own hosting authority;
    /// `Ok(true)` once its absence is confirmed. An attempt has no placement yet.
    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String>;
    /// Interfaces §§4, 4.2: a TLS connection to the rental's daughter at `endpoint`, which proves the
    /// parent's key of that rental.
    async fn connect(&self, rental: &Rental, endpoint: &Origin) -> Option<Box<dyn Connection>>;
}

/// The fixed inputs of the run: the approved release and daughter manifest (Interfaces §3) and
/// the seller's identity.
pub struct Inputs {
    pub release: NetworkRelease,
    pub manifest: DaughterManifest,
    pub seller_wallet: A64,
    pub seller_wallet_id: [u8; 32],
    pub seller_operational_key: [u8; 32],
    /// The parent's actual reachable public control-plane IP literals, canonical, sorted and
    /// unique: the measured CVM's public TLS address (T §8.1). A BYOP Assignment signs their
    /// hash, and its Sandbox alone gets them (GOSH Sandbox §5 "Customer BYOP", Interfaces §4.2).
    pub parent_addresses: Vec<String>,
    /// Security Protocol S8.2: the seller funds the daughter's inference wallet at its
    /// address. The amount covers the wallet Init and its outbound Boosts deploy
    /// (`network::NetworkChain::wallet_init_funding`).
    pub wallet_init_funding: u128,
    /// S8.4: the configured storage funding of a CLOSED order.
    pub storage: sandbox::StorageFunding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    /// Verified; its own events are read before anything is reserved (§2, step 4).
    Read,
    /// Pending without a slot: the configuration or capacity does not take it now (§2, step 4).
    Waiting,
    /// Slot reserved; no provisioning attempt is outstanding.
    Provision,
    /// A provisioning attempt was accepted or its outcome is unknown: only `find` (§§1, 3).
    Ordered,
    Placed(Placed),
    /// The exchange failed verification. No other assignment follows it.
    Stalled(Placed),
    /// The daughter accepted the assignment, and its Session is asked for on the held assigning
    /// connection until it answers. Security Protocol S8.2, inference only: the provisional
    /// Session names the inference wallet key; the seller funds the wallet's address once, then
    /// waits for the daughter's own wallet Init before the final Session.
    Preparing {
        placed: Placed,
        accepted: Box<Accepted>,
        /// `None` before the provisional Session, and without inference.
        buyer_identity: Option<([u8; 32], [u8; 32])>,
        funded: Option<Outcome>,
    },
    /// The prepared Delivery and the outcome of its W4 invoice, if sent. The assigning
    /// connection is held for the original evidence handoff (Extensions X12.2).
    Delivering {
        placed: Placed,
        delivery: Box<Delivery>,
        /// The complete original evidence that `delivery.evidence_sha256` commits to.
        evidence: Box<DeliveryEvidence>,
        /// Security Protocol S3, S4: the block id and block time of the order decision
        /// checkpoint the Session view was appraised at, the Decision of the certificate.
        decision: ([u8; 32], u64),
        sent: Option<Outcome>,
    },
    /// This seller delivered; `ends_at` is the committed paid end.
    Active {
        placed: Option<Placed>,
        ends_at: u64,
        close: Option<Outcome>,
    },
    /// §5: stop and clean up; `created` says a provisioning attempt may still produce a resource.
    Cleanup {
        placed: Option<Placed>,
        created: bool,
        release: Option<Submission>,
    },
    Done,
}

/// The assignment of the connection the seller holds, which its daughter accepted once the
/// parent signed it (Interfaces §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Accepted {
    boot: AttestationOpening<Boot>,
    /// Extensions X12: the original historical appraisal of `boot`.
    boot_view: AppraisalView,
    assignment: Assignment,
    /// Zero until the parent's answer.
    parent_signature: [u8; 64],
    assignment_signature: [u8; 64],
    spki: [u8; 32],
}

/// T §10.12, Interfaces §§4.2-4.3: only the protected seller snapshot retains
/// the private opening and the original evidence needed before Delivery.
#[derive(Default)]
pub struct Assignments(
    std::sync::Mutex<BTreeMap<A64, PendingAssignment>>,
    /// GOSH Sandbox §3: the key that signed the machine order of each rental that has not ended.
    std::sync::Mutex<BTreeMap<A64, SigningKey>>,
);

#[derive(Clone)]
struct PendingAssignment {
    accepted: Box<Accepted>,
    body: Vec<u8>,
    addresses: Vec<String>,
    salt: [u8; 32],
    /// S8.2: after a restart wait for this wallet's verified Init.
    funding: Option<([u8; 32], [u8; 32])>,
}

type BuyerProof = (([u8; 32], [u8; 32]), Checkpoint);

impl Assignments {
    pub(crate) fn replace(&self, restored: Self) {
        *self.0.lock().unwrap() = restored.0.into_inner().unwrap();
        *self.1.lock().unwrap() = restored.1.into_inner().unwrap();
    }

    pub(crate) fn keep_key(&self, order: &A64, key: &SigningKey) {
        self.1.lock().unwrap().insert(*order, key.clone());
    }

    pub(crate) fn order_keys(&self) -> Vec<SigningKey> {
        self.1.lock().unwrap().values().cloned().collect()
    }

    /// Drops the keys of the rentals that `ended`; whether there was one.
    fn drop_keys(&self, ended: impl Fn(&A64) -> bool) -> bool {
        let mut keys = self.1.lock().unwrap();
        let before = keys.len();
        keys.retain(|order, _| !ended(order));
        keys.len() != before
    }

    pub(crate) fn keys_snapshot(&self) -> Option<serde_json::Value> {
        let keys = self.1.lock().unwrap();
        let row =
            |(order, key): (&A64, &SigningKey)| [hex::encode(order), hex::encode(key.to_bytes())];
        (!keys.is_empty()).then(|| serde_json::json!(keys.iter().map(row).collect::<Vec<_>>()))
    }

    fn funding(&self, order: &A64, key: ([u8; 32], [u8; 32])) -> bool {
        let mut pending = self.0.lock().unwrap();
        let Some(saved) = pending.get_mut(order) else {
            return false;
        };
        saved.funding = Some(key);
        true
    }

    fn get(&self, order: &A64) -> Option<PendingAssignment> {
        self.0.lock().unwrap().get(order).cloned()
    }

    pub(crate) fn snapshot(&self) -> Option<serde_json::Value> {
        let pending = self.0.lock().unwrap();
        if pending.is_empty() {
            return None;
        }
        let rows = pending.values().map(
            |PendingAssignment {
                 accepted,
                 body,
                 funding,
                 ..
             }| {
                serde_json::json!([
                    hex::encode(accepted.boot.to_canonical()),
                    hex::encode(accepted.boot_view.to_canonical()),
                    hex::encode(body),
                    funding.map(|(id, key)| [hex::encode(id), hex::encode(key)])
                ])
            },
        );
        Some(serde_json::Value::Array(rows.collect()))
    }

    pub(crate) fn restore(state: &serde_json::Value) -> Option<Self> {
        let mut pending = BTreeMap::new();
        if let Some(rows) = state.get("assignments") {
            for row in rows.as_array()? {
                let [boot, view, request, funding] = row.as_array()?.as_slice() else {
                    return None;
                };
                let boot =
                    AttestationOpening::<Boot>::from_canonical(&hex::decode(boot.as_str()?).ok()?)
                        .ok()?;
                let boot_view =
                    AppraisalView::from_canonical(&hex::decode(view.as_str()?).ok()?).ok()?;
                let body = hex::decode(request.as_str()?).ok()?;
                let funding = match funding {
                    serde_json::Value::Null => None,
                    pair => {
                        let [id, key] = pair.as_array()?.as_slice() else {
                            return None;
                        };
                        Some((
                            hex::decode(id.as_str()?).ok()?.try_into().ok()?,
                            hex::decode(key.as_str()?).ok()?.try_into().ok()?,
                        ))
                    }
                };
                let mut reader = Reader::new(&body).ok()?;
                let mut o = reader.obj().ok()?;
                let assignment = Assignment::decode(o.key("assignment").ok()?).ok()?;
                let assignment_signature = o.key("assignment_signature").ok()?.hex().ok()?;
                let addresses = o.key("parent_addresses").ok()?.array(Reader::string).ok()?;
                let parent_signature = o.key("parent_signature").ok()?.hex().ok()?;
                let salt = o.key("salt").ok()?.hex().ok()?;
                o.end().ok()?;
                reader.finish().ok()?;
                if assignment.boot_sha256 != boot.record.sha256()
                    || assignment.parent_addresses_sha256
                        != sandbox_records::parent_addresses_sha256(&addresses, &salt)
                {
                    return None;
                }
                let order = assignment.lease;
                let accepted = Accepted {
                    spki: boot.record.tls_spki_sha256,
                    boot,
                    boot_view,
                    assignment,
                    parent_signature,
                    assignment_signature,
                };
                if pending
                    .insert(
                        order,
                        PendingAssignment {
                            accepted: Box::new(accepted),
                            body,
                            addresses,
                            salt,
                            funding,
                        },
                    )
                    .is_some()
                {
                    return None;
                }
            }
        }
        let mut keys = BTreeMap::new();
        if let Some(rows) = state.get("order_keys") {
            for row in rows.as_array()? {
                let [order, seed] = row.as_array()?.as_slice() else {
                    return None;
                };
                let order = hex::decode(order.as_str()?).ok()?.try_into().ok()?;
                let seed = hex::decode(seed.as_str()?).ok()?.try_into().ok()?;
                keys.insert(order, SigningKey::from_bytes(&seed));
            }
        }
        Some(Self(
            std::sync::Mutex::new(pending),
            std::sync::Mutex::new(keys),
        ))
    }
}

struct Work {
    created_at: Option<u64>,
    /// Last close submission and its observed balance. After a definitive
    /// funding failure, the next existing account read must show a credit.
    closing_balance: Option<(u64, u128)>,
    needs_funding: bool,
    rental: Rental,
    phase: Phase,
    after: Option<String>,
    /// The latest verified `lease_delivered` and whether `lease_closed` was verified.
    delivered: Option<sandbox::Delivered>,
    closed: bool,
    /// Extensions X7.1: the orders that the lease authorized.
    authorized: usize,
    /// The module releases whose committed `release_requested` was verified (§5).
    released: Vec<SandboxReleaseDaughter>,
    seen_failures: BTreeSet<[u8; 32]>,
    /// Native refusals of the Order's forwarded release by its operator contract.
    /// Security Protocol S3, S4: the block id and block time in seconds of the newest verified
    /// event of the order, or of the seller's later registration while the order is pending: the
    /// order decision checkpoint of the next signing.
    checkpoint: Option<([u8; 32], u64)>,
    /// Security Protocol S4: the Assignment of the held assigning connection without the
    /// parent's answer, and the salt of its addresses (Interfaces §2).
    unsigned: Option<(Box<Accepted>, [u8; 32])>,
    /// Extensions X12: the delivery this run certified and the current transport binding of its
    /// daughter; after a restart, or a committed generation this run did not send, recovered
    /// from the daughter's bounded evidence reads (X12.1).
    committed: Option<Box<rekey::Committed>>,
    /// Extensions X12: the binding and Session digests of the order's verified
    /// `tee.sandbox.rekey` events, by generation from 1.
    rekeys: Vec<([u8; 32], [u8; 32])>,
    /// Security Protocol S5: the daughter's original continuity is lost; no successor exchange.
    lost: bool,
}

/// A call that this run sent through the seller wallet.
struct Sent {
    /// The rental that it serves.
    rental: A64,
    to: A64,
    method: String,
    fuel: u128,
    /// The guest time from which its execution is looked for (`Market::executed`).
    from: u64,
    /// P19: whether the wallet executed it, once proved.
    executed: Option<bool>,
}

/// The seller's Sandbox run (§§1-5). The pass and the rentals with their daughters share it.
pub struct Lifecycle {
    inputs: Inputs,
    started: std::sync::OnceLock<u64>,
    state: std::sync::Mutex<State>,
    /// M G11: each call sent, by its W1 ingress nonce.
    sent: std::sync::Mutex<BTreeMap<u64, Sent>>,
    /// The assigning connection of each `Preparing` rental: the final Session is attested on it
    /// (Interfaces §4.2). It is not kept across a restart.
    connections: std::sync::Mutex<BTreeMap<A64, Box<dyn Connection>>>,
    silent: Arc<Silent>,
    waits: Waits,
}

/// What all rentals of a run share. A step of a rental never holds it while it waits.
#[derive(Default)]
struct State {
    slots: Slots,
    /// The seller's committed service configuration, its newest verified `configured`.
    config: Option<SandboxConfigure>,
    /// The cursor of the service's `configured` reads.
    configured: Option<String>,
    after: Option<String>,
    /// The cursor of the seller wallet's `tee.call.failed` reads.
    failures: Option<String>,
    work: BTreeMap<A64, Work>,
}

/// The steps that wait for a machine or its deployment module. Such a wait has no time of its
/// own and holds up no other rental: it ends with the answer, the break of the connection or the end of the lease.
#[derive(Default)]
pub struct Silent {
    waiting: AtomicUsize,
    /// The waiting rentals whose lease ended.
    over: std::sync::Mutex<BTreeSet<A64>>,
    changed: tokio::sync::Notify,
}

impl Silent {
    async fn wait<T>(&self, order: &A64, answer: impl Future<Output = Option<T>>) -> Option<T> {
        self.track(self.until_close(order, answer)).await
    }

    async fn track<T>(&self, answer: impl Future<Output = T>) -> T {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let result = answer.await;
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        result
    }

    pub(crate) async fn until_close<T>(
        &self,
        order: &A64,
        answer: impl Future<Output = Option<T>>,
    ) -> Option<T> {
        let over = async {
            loop {
                let changed = self.changed.notified();
                if self.over.lock().unwrap().contains(order) {
                    return;
                }
                changed.await;
            }
        };
        tokio::select! {
            biased;
            answer = answer => answer,
            () = over => None,
        }
    }
}

/// A connection to the daughter of `order`.
struct Rented {
    inner: Box<dyn Connection>,
    order: A64,
    silent: Arc<Silent>,
}

#[async_trait]
impl Connection for Rented {
    fn spki_sha256(&self) -> [u8; 32] {
        self.inner.spki_sha256()
    }
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>> {
        let answer = self.inner.post(path, body);
        self.silent.wait(&self.order, answer).await
    }
    fn is_open(&self) -> bool {
        self.inner.is_open()
    }
}

/// What the delivery exchange with a daughter ended in.
enum Exchange {
    /// Nothing was assigned: the exchange may run again.
    Again,
    /// The daughter's answer does not hold after the submission.
    Stalled,
    /// The accepted assignment and the assigning connection.
    Assigned(Box<Accepted>, Box<dyn Connection>),
    /// The Delivery, its evidence and the decision checkpoint of the Session view.
    Prepared(Box<(Delivery, DeliveryEvidence, ([u8; 32], u64))>),
}

impl Lifecycle {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            started: Default::default(),
            state: Default::default(),
            sent: Default::default(),
            connections: Default::default(),
            silent: Default::default(),
            waits: Waits::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Interfaces §4.2: a new connection to the daughter of `rental`.
    async fn connect(
        &self,
        hosting: &dyn Hosting,
        rental: &Rental,
        endpoint: &Origin,
    ) -> Option<Box<dyn Connection>> {
        let order = rental.order.order;
        let connected = hosting.connect(rental, endpoint);
        let inner = self.silent.wait(&order, connected).await?;
        Some(Box::new(Rented {
            inner,
            order,
            silent: self.silent.clone(),
        }))
    }

    /// The committed service configuration this run applies, if any (§1).
    pub fn config(&self) -> Option<SandboxConfigure> {
        self.state().config
    }

    /// The slots held (§1).
    pub fn used(&self) -> u64 {
        self.state().slots.used()
    }

    pub fn stage(&self, order: &A64) -> Option<Stage> {
        self.state().slots.stage(order)
    }

    /// One pass and one action of each rental, one after the other.
    pub async fn step(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
    ) {
        let (orders, admit) = self.pass(market, hosting, &BTreeSet::new()).await;
        for order in &orders {
            self.advance(market, hosting, appraiser, order, admit).await;
        }
    }

    /// One pass: configuration, discovery and the watched orders' events. The rentals that act
    /// now, and whether a new one may; the `busy` ones still wait for their machine.
    async fn pass(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        busy: &BTreeSet<A64>,
    ) -> (Vec<A64>, bool) {
        self.started.get_or_init(|| market.now_s());
        #[cfg(feature = "test-certificates")]
        {
            self.state().slots.now = market.now_s();
        }
        let ended = |order: &A64| {
            let state = self.state();
            state
                .work
                .get(order)
                .is_some_and(|w| w.phase == Phase::Done)
        };
        if market.assignments().drop_keys(ended) {
            // A failed store leaves the snapshot dirty for the regular writer.
            market.save_assignments().await;
        }
        self.forget(busy);
        self.read_failures(market).await;
        let configured = self.read_configuration(market).await;
        let after = self.state().after.clone();
        let orders = market.orders(after).await;
        let discovered = if let Ok((orders, after)) = self.waits.note("the orders", orders) {
            self.state().after = after;
            // Only the order's selected seller provisions it.
            for order in orders
                .into_iter()
                .filter(|o| o.terms.seller_wallet == self.inputs.seller_wallet)
            {
                let identity = sbc3::rental_correlation(
                    &self.inputs.release.network,
                    &order.order,
                    &self.inputs.seller_wallet,
                );
                self.state().work.entry(order.order).or_insert(Work {
                    created_at: None,
                    closing_balance: None,
                    needs_funding: false,
                    rental: Rental { order, identity },
                    phase: Phase::Read,
                    after: None,
                    delivered: None,
                    closed: false,
                    authorized: 0,
                    released: Vec::new(),
                    seen_failures: BTreeSet::new(),
                    checkpoint: None,
                    unsigned: None,
                    committed: None,
                    rekeys: Vec::new(),
                    lost: false,
                });
            }
            true
        } else {
            false
        };
        let mut admit = configured && discovered;
        let orders: Vec<A64> = self.state().work.keys().copied().collect();
        let mut over = BTreeSet::new();
        let mut read = Vec::new();
        for order in orders {
            let new = self.read_events(market, &order).await;
            let state = self.state();
            let work = &state.work[&order];
            if busy.contains(&order) {
                let ended = |d: sandbox::Delivered| market.now_s() >= d.ends_at;
                if work.closed || work.delivered.is_some_and(ended) {
                    over.insert(order);
                }
            } else if new {
                read.push(order);
            } else if matches!(work.phase, Phase::Read | Phase::Waiting) {
                // This order may already occupy a slot that has not been restored.
                admit = false;
            }
        }
        *self.silent.over.lock().unwrap() = over;
        self.silent.changed.notify_waiters();
        // §1: the rentals recovered from chain and hosting state hold their slots before any
        // order of this pass reserves one.
        let mut advance = Vec::new();
        for order in read {
            let phase = self.state().work[&order].phase.clone();
            if matches!(phase, Phase::Read | Phase::Waiting) {
                match self.recover_slot(hosting, &order).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(_) => {
                        admit = false;
                        continue;
                    }
                }
            }
            self.apply_terminal(&order);
            advance.push(order);
        }
        (advance, admit)
    }

    /// M 3.1: whether a paid rental is not delivered yet or a call of this run waits for its
    /// effect.
    fn under_way(&self) -> bool {
        let unknown = |outcome: Option<Outcome>| {
            matches!(outcome, Some(Outcome::Accepted | Outcome::Unknown))
        };
        self.state().work.values().any(|work| match &work.phase {
            Phase::Done => false,
            Phase::Read
            | Phase::Waiting
            | Phase::Stalled(_)
            | Phase::Provision
            | Phase::Ordered
            | Phase::Placed(_)
            | Phase::Preparing { .. }
            | Phase::Delivering { .. } => true,
            Phase::Active { close, .. } => {
                let rekey = work.committed.as_ref().and_then(|c| c.awaited());
                unknown(*close) || unknown(rekey)
            }
            Phase::Cleanup { release, .. } => {
                work.released.is_empty() && unknown(release.as_ref().map(|r| r.outcome))
            }
        })
    }

    /// Until every rental has acted or waits for its machine.
    async fn settled(
        &self,
        rentals: &mut FuturesUnordered<impl Future<Output = A64>>,
        busy: &mut BTreeSet<A64>,
    ) {
        std::future::poll_fn(|cx| loop {
            match rentals.poll_next_unpin(cx) {
                Poll::Ready(Some(order)) => busy.remove(&order),
                _ if rentals.len() <= self.silent.waiting.load(Ordering::SeqCst) => {
                    return Poll::Ready(());
                }
                _ => return Poll::Pending,
            };
        })
        .await
    }

    /// §1, §5 "Seller configuration retains sandbox.configure", Security Protocol (ServiceInit):
    /// the seller sets its service's configuration with its own wallet; this run reads the
    /// committed `configured` events of that exact service and applies the newest, also while
    /// running. Without one it provisions nothing; disabling stops new slots only. A newest row
    /// that is not a valid configuration leaves no configuration: no older row stands in for it,
    /// and new provisioning stops as a disable does until a valid one is committed.
    async fn read_configuration(&self, market: &dyn Market) -> bool {
        let Ok(service) =
            sandbox::service_address(&self.inputs.release, &self.inputs.seller_wallet_id)
        else {
            return false;
        };
        let after = self.state().configured.clone();
        let read = market.configured(&service, after).await;
        let Ok((events, after)) = self.waits.note("the service configuration", read) else {
            return false;
        };
        if let Some(newest) = events.last() {
            match sandbox::configured(newest, &service) {
                Some(config) => {
                    self.state().config = Some(config);
                    self.state().slots.configure(config);
                }
                None => {
                    let config = self.state().config.take();
                    if let Some(config) = config {
                        self.state().slots.configure(SandboxConfigure {
                            enabled: false,
                            ..config
                        });
                    }
                }
            }
        }
        if after.is_some() {
            self.state().configured = after;
        }
        true
    }

    /// A rental that is over and cleaned up needs nothing more: its order is discovered once, and
    /// a restart reads it from the chain again. Its sent calls go with it.
    fn forget(&self, busy: &BTreeSet<A64>) {
        let mut state = self.state();
        let State { work, slots, .. } = &mut *state;
        work.retain(|order, work| {
            let over = work.phase == Phase::Done && !busy.contains(order);
            if over {
                slots.forget(order);
            }
            !over
        });
        self.sent
            .lock()
            .unwrap()
            .retain(|_, sent| work.contains_key(&sent.rental));
    }

    /// M G11, §5, EP-02: the seller wallet's new `tee.call.failed` rows. They are read before
    /// this pass sends anything, so each concerns an earlier send: a recipient's proven refusal
    /// of a sent configuration, close or release permits its identical resend.
    async fn read_failures(&self, market: &dyn Market) {
        let wallet = self.inputs.seller_wallet;
        let after = self.state().failures.clone();
        let (events, after) = match market.call_failures(&wallet, after).await {
            Ok(read) => read,
            Err(error) => {
                // A refusal that cannot be read is never silent (M G11).
                println!(
                    "{}",
                    serde_json::json!({"read_failed":{"events":sandbox::CALL_FAILED,"error":error}})
                );
                return;
            }
        };
        // P19: the current registration is read again after a `bad_cert`; without it the rows are
        // read again in the next pass.
        let bad_cert = |e| sandbox::call_failed(e, &wallet).is_some_and(|f| f.status == BAD_CERT);
        let registered_at = if events.iter().any(bad_cert) {
            let Some((_, block)) = market.registration(&wallet).await else {
                return;
            };
            block.1
        } else {
            0
        };
        if !events.is_empty() {
            self.state().failures = after;
        }
        let sent = |outcome: &mut Option<Outcome>| {
            if matches!(outcome, Some(Outcome::Accepted | Outcome::Unknown)) {
                *outcome = Some(Outcome::Refused);
            }
        };
        for failed in events
            .iter()
            .filter_map(|e| sandbox::call_failed(e, &wallet))
        {
            // M G11: a refusal names its call by the original W1 ingress nonce and destination,
            // whichever of it and the call's `tee.wallet.sent` is read first.
            let method = match self.sent.lock().unwrap().get(&failed.nonce) {
                Some(sent) if sent.to == failed.to => {
                    let method = crate::calls::call_method_id(&sent.method);
                    // G6: the same amount never covers it, so it is not sent again.
                    if failed.status == 31 {
                        println!(
                            "{}",
                            serde_json::json!({"release_error":{"error":"out of the receiver reserve",
                                "method":sent.method,"to":hex::encode(failed.to),"nonce":failed.nonce,
                                "status":failed.status,"fuel":sent.fuel.to_string()}})
                        );
                        continue;
                    }
                    method
                }
                _ => continue,
            };
            let named = |name: &str| method == crate::calls::call_method_id(name);
            let mut state = self.state();
            let Some(work) = state.work.get_mut(&failed.to) else {
                continue;
            };
            if named("sandbox.rekey") {
                if let Some(committed) = work.committed.as_mut() {
                    committed.refused();
                }
                continue;
            }
            match &mut work.phase {
                Phase::Active { close, .. } if named("sandbox.close") => {
                    if work
                        .closing_balance
                        .is_some_and(|(nonce, _)| nonce == failed.nonce)
                    {
                        const NOT_COVERED: u64 = tee_market_api::status::NOT_COVERED as u64;
                        work.needs_funding = matches!(failed.status, 56 | 12 | NOT_COVERED);
                        sent(close);
                    }
                }
                Phase::Cleanup { release, .. } if named("sandbox.release_daughter") => {
                    if let Some(release) =
                        release.as_mut().filter(|r| r.nonce == Some(failed.nonce))
                    {
                        // The same fixed reserve never covers it, so it is not sent again.
                        if failed.status == u64::from(tee_market_api::status::NOT_COVERED) {
                            println!(
                                "{}",
                                serde_json::json!({"defect":{"to":hex::encode(failed.to),"method":"sandbox.release_daughter","status":failed.status}})
                            );
                        } else {
                            release.outcome = Outcome::Refused;
                        }
                    }
                }
                // M P19: rebuild after not_active or an obsolete signing certificate (X12.2).
                Phase::Delivering {
                    sent: invoice,
                    decision,
                    ..
                } if named("sandbox.invoice") => {
                    let outdated = failed.status == BAD_CERT && decision.1 < registered_at;
                    if failed.status == NOT_ACTIVE || outdated {
                        sent(invoice)
                    } else {
                        println!(
                            "{}",
                            serde_json::json!({"defect":{"to":hex::encode(failed.to),"method":"sandbox.invoice","status":failed.status}})
                        );
                    }
                }
                _ => {}
            }
        }
    }

    /// §§2, 5: reads the order's new verified events and applies them; `false` after a failed
    /// read, which leaves the order as it was.
    async fn read_events(&self, market: &dyn Market, order: &A64) -> bool {
        let after = match self.state().work.get(order) {
            Some(work) if work.phase != Phase::Done => work.after.clone(),
            _ => return false,
        };
        let read = market.order_events(order, after).await;
        let what = format!("the events of {}", hex::encode(order));
        let Ok((events, after)) = self.waits.note(&what, read) else {
            return false;
        };
        if events.iter().any(|e| {
            sandbox::lease_delivered(e, order).is_some()
                || sandbox::lease_closed(e, order).is_some()
        }) {
            let removed = market.assignments().0.lock().unwrap().remove(order);
            if removed.is_some() {
                // A failed store leaves the snapshot dirty for the regular writer.
                market.save_assignments().await;
            }
        }
        let mut state = self.state();
        let Some(work) = state.work.get_mut(order) else {
            return false;
        };
        if !events.is_empty() {
            work.after = after;
        }
        for event in &events {
            if let Ok(block) = hex::decode(&event.block_id) {
                if let Ok(block) = block.try_into() {
                    work.checkpoint = Some((block, event.time));
                }
            }
            if event.event_name == sandbox::ORDER_CREATED {
                work.created_at.get_or_insert(event.time);
            }
            if event.event_name == "tee.sandbox.order_authorized" {
                work.authorized += 1;
            }
            if let Some(delivered) = sandbox::lease_delivered(event, order) {
                work.delivered.get_or_insert(delivered);
            } else if sandbox::lease_closed(event, order).is_some() {
                work.closed = true;
            } else if let Some(request) = sandbox::release_requested(event, order) {
                work.released.push(request);
            } else if let Some((to, hash, status)) = sandbox::failed_release(event, order) {
                let r = &self.inputs.release;
                // The callback names the operator contract, without the R2 number.
                // Only an unambiguous request permits a new paid send.
                let mut matching = work.released.iter().enumerate().filter(|(_, req)| {
                    sbc3::operator_order(&r.network, &r.market_package_vector, &req.operator).ok()
                        == Some(to)
                });
                if let Some((i, _)) = matching.next() {
                    if matching.next().is_none() && work.seen_failures.insert(hash) {
                        // G6: the Order's fixed reserve is too small. The same amount never covers it.
                        let out_of_fuel = status == 31;
                        eprintln!(
                            "{}miner.order.release_daughter refused by {} with status {status}",
                            if out_of_fuel { "release error: " } else { "" },
                            hex::encode(to)
                        );
                        work.released.remove(i);
                        if let Phase::Cleanup { release, .. } = &mut work.phase {
                            release.take_if(|_| !out_of_fuel);
                        }
                    }
                }
            } else if let Some(rekeyed) = sandbox::rekey(event, order) {
                let (generation, binding) = (rekeyed.generation, rekeyed.binding_sha256);
                let session = rekeyed.session_sha256;
                // The order commits each generation once, in order.
                if generation == work.rekeys.len() as u64 + 1 {
                    work.rekeys.push((binding, session));
                }
                // A generation this run did not send leaves the binding to be recovered.
                if work
                    .committed
                    .as_mut()
                    .is_some_and(|c| !c.committed(generation, &binding))
                {
                    work.committed = None;
                }
            }
        }
        true
    }

    /// The rental's next action under its phase and the order's verified state.
    async fn advance(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        order: &A64,
        admit: bool,
    ) {
        let Some((rental, phase, unsigned)) = self.state().work.get(order).map(|work| {
            (
                work.rental.clone(),
                work.phase.clone(),
                work.unsigned.is_some(),
            )
        }) else {
            return;
        };
        // A restart reconstructs the placement independently. Never request another
        // Boot or send the opening to a replacement allocation.
        if let (Phase::Placed(placed), false) = (&phase, unsigned) {
            if let Some(PendingAssignment {
                accepted,
                funding,
                addresses,
                salt,
                ..
            }) = market.assignments().get(order)
            {
                if accepted.assignment.allocation == placed.placement.sha256()
                    && accepted.assignment.terms_sha256 == rental.order.terms_sha256
                    && accepted.assignment.seller_wallet == self.inputs.seller_wallet
                    && accepted.assignment.network == self.inputs.release.network
                    && self.pending(order)
                    && current_epoch(market, placed).await
                    && self
                        .sign_assignment(
                            market,
                            appraiser,
                            &rental,
                            placed,
                            &accepted,
                            (addresses, salt),
                        )
                        .await
                        == Some(accepted.parent_signature)
                {
                    self.set(
                        order,
                        Phase::Preparing {
                            placed: placed.clone(),
                            accepted,
                            buyer_identity: funding,
                            funded: funding.map(|_| Outcome::Unknown),
                        },
                    );
                }
                return;
            }
        }
        // Interfaces §4.2: restore the assigning connection before continuing
        // the pending exchange. The original Boot pins the daughter's TLS key.
        if let Phase::Preparing { placed, .. }
        | Phase::Delivering {
            placed,
            sent: None | Some(Outcome::Refused),
            ..
        } = &phase
        {
            if self.pending(order) && !self.held().contains_key(order) {
                let Some(PendingAssignment {
                    accepted,
                    body: request,
                    ..
                }) = market.assignments().get(order)
                else {
                    return;
                };
                let Some(mut connection) = self.connect(hosting, &rental, &placed.endpoint).await
                else {
                    return;
                };
                if connection.spki_sha256() != accepted.spki
                    || connection
                        .post("/v1/sandbox/assign", request)
                        .await
                        .as_deref()
                        != Some(b"{}")
                {
                    return;
                }
                self.held().insert(*order, connection);
            }
        }
        match phase {
            Phase::Read | Phase::Waiting => {
                // §2, step 4: the configured price, profile, enable switch and capacity. GOSH
                // Sandbox §5 "Customer BYOP": a missing parent address inventory blocks BYOP.
                let blocked =
                    !admit || rental.order.terms.byop && self.inputs.parent_addresses.is_empty();
                let phase = if blocked || !self.funded(market, &rental.order).await {
                    Phase::Waiting
                } else {
                    match self.state().slots.consider(&rental.order) {
                        Ok(()) => Phase::Provision,
                        Err(Skip::Duplicate) => Phase::Done,
                        Err(_) => Phase::Waiting,
                    }
                };
                self.set(order, phase);
            }
            Phase::Provision => {
                // §§1, 3: an existing resource of this rental is never created again.
                match self.find(hosting, &rental).await {
                    Ok(Found::Placed(placed)) => self.set(order, Phase::Placed(*placed)),
                    // §3: an attempt of unknown result is never repeated (also after a restart).
                    Ok(Found::Attempt | Found::Retired | Found::Failed(_)) => {
                        self.set(order, Phase::Ordered)
                    }
                    Ok(Found::None) if admit && self.pending(order) => {
                        // §1: a disable stops a purchase that has not started.
                        if !self.state().slots.still_admitted(&rental.order) {
                            self.set(order, Phase::Waiting);
                            return;
                        }
                        // §2: the balance again before the spending; without it no slot is held.
                        if !self.funded(market, &rental.order).await {
                            self.state().slots.release(order);
                            self.set(order, Phase::Waiting);
                            return;
                        }
                        // A paid send may outlive the lease. Record its outcome before cleanup.
                        if matches!(
                            hosting.provision(&rental).await,
                            Outcome::Accepted | Outcome::Unknown
                        ) {
                            self.set(order, Phase::Ordered);
                        }
                    }
                    _ => {}
                }
            }
            Phase::Ordered => match self.find(hosting, &rental).await {
                Ok(Found::Placed(placed)) => self.set(order, Phase::Placed(*placed)),
                // A definitive refusal left no paid attempt. Re-enter the existing
                // provisioning gate, which rechecks admission, balance and pending status.
                Ok(Found::None) if self.pending(order) => self.set(order, Phase::Provision),
                // Only an undelivered attempt has this disposition (M D5).
                Ok(found @ (Found::Retired | Found::Failed(_))) if self.pending(order) => {
                    if let Found::Failed(reason) = found {
                        let _ = self.waits.note::<()>(&daughter_of(order), Err(reason));
                    }
                    if hosting.clean(&rental, None).await == Ok(true) {
                        self.cleaned(order);
                    }
                }
                _ => {}
            },
            Phase::Placed(placed) => {
                let Some(placed) = refreshed(hosting, &rental, placed).await else {
                    return;
                };
                let exchange = self
                    .exchange(market, hosting, appraiser, &rental, &placed)
                    .await;
                let missing = "no assignment yet".to_owned();
                let answer = match exchange {
                    Exchange::Again => Err(missing),
                    _ => Ok(()),
                };
                let _ = self.waits.note(&daughter_of(order), answer);
                if let Exchange::Assigned(accepted, connection) = exchange {
                    self.set(
                        order,
                        Phase::Preparing {
                            placed: placed.clone(),
                            accepted: accepted.clone(),
                            buyer_identity: None,
                            funded: None,
                        },
                    );
                    if !connection.is_open() {
                        return;
                    }
                    self.held().insert(*order, connection);
                    self.prepare(appraiser, &rental, placed, accepted).await;
                } else if matches!(exchange, Exchange::Stalled) {
                    self.set(order, Phase::Stalled(placed));
                }
            }
            Phase::Preparing {
                placed,
                accepted,
                buyer_identity,
                funded,
            } => {
                if !self.pending(order) {
                    return;
                }
                let Some((wallet_id, operational_key)) = buyer_identity else {
                    return self.prepare(appraiser, &rental, placed, accepted).await;
                };
                let release = &self.inputs.release;
                let Ok(wallet) =
                    sbc3::wallet(&release.network, &release.market_package_vector, &wallet_id)
                else {
                    return self.set(order, Phase::Stalled(placed));
                };
                // S8.2: the seller funds the actual native wallet bootstrap; an accepted funding
                // is never sent again, an unknown one only when it never ran (P19).
                if funded.is_none_or(|outcome| outcome == Outcome::Refused) {
                    let call = WalletCall {
                        to: wallet,
                        method: "receive".into(),
                        body: serde_json::json!({}),
                        value: self.inputs.wallet_init_funding,
                    };
                    // T §10.12, S8.2: after an interrupted send only the native
                    // Init proves the wallet ready. Silence permits no second funding.
                    if !market
                        .assignments()
                        .funding(order, (wallet_id, operational_key))
                        || !market.save_assignments().await
                    {
                        return;
                    }
                    let outcome = self.send(market, order, call).await;
                    self.set(
                        order,
                        Phase::Preparing {
                            placed,
                            accepted,
                            buyer_identity,
                            funded: Some(outcome),
                        },
                    );
                    return;
                }
                // S8.2: the seller verifies the daughter's successful native wallet Init itself
                // before it asks for the final Session.
                let Some(init) = market.buyer_wallet_init(&wallet_id).await else {
                    let created = self
                        .state()
                        .work
                        .get(order)
                        .and_then(|work| work.created_at);
                    if funded == Some(Outcome::Unknown)
                        && self.never_ran(market, &wallet, "receive", created).await
                    {
                        self.set(
                            order,
                            Phase::Preparing {
                                placed,
                                accepted,
                                buyer_identity,
                                funded: Some(Outcome::Refused),
                            },
                        );
                    }
                    return;
                };
                self.finish_held(
                    appraiser,
                    &rental,
                    placed,
                    &accepted,
                    Some(((wallet_id, operational_key), init)),
                    None,
                )
                .await
            }
            Phase::Delivering {
                placed,
                delivery,
                evidence,
                decision,
                mut sent,
            } => {
                // P19: an invoice that its wallet passed over has no effect.
                if sent == Some(Outcome::Unknown)
                    && self.never_ran(market, order, "sandbox.invoice", None).await
                {
                    sent = Some(Outcome::Refused);
                }
                // §3: an accepted or unknown delivery is never sent again; a proven refusal
                // is, while the order is still pending.
                let again = match sent {
                    None => true,
                    Some(outcome) => self.state().slots.may_retry(order, outcome),
                };
                if again && self.pending(order) {
                    // S4: S2/S3 again immediately before the certificate.
                    let Some(placed) = refreshed(hosting, &rental, placed).await else {
                        return;
                    };
                    if !current_epoch(market, &placed).await {
                        return;
                    }
                    // S4: the exact pending order still has its money for the delivery, which
                    // comes at most the lifetime of the invoice later.
                    if !self.funded(market, &rental.order).await {
                        return;
                    }
                    let Some((registration, checkpoint)) = self.decided_at(market, order).await
                    else {
                        return;
                    };
                    // X12, X12.2: a decision before the current registration, pending or of a
                    // refused invoice, gives way to a new one, with a fresh Session and the
                    // original Boot and Assignment. The next pass reads the order again, still
                    // pending, before the certificate.
                    if decision.1 < checkpoint.1 {
                        let evidence = *evidence;
                        let session = evidence.session.record;
                        let buyer_wallet = session
                            .inference
                            .and_then(|i| stable_signer(i.buyer_wallet));
                        let accepted = Accepted {
                            spki: evidence.boot.record.tls_spki_sha256,
                            boot: evidence.boot,
                            boot_view: evidence.boot_view,
                            assignment: evidence.assignment,
                            parent_signature: evidence.parent_signature,
                            assignment_signature: evidence.assignment_signature,
                        };
                        return self
                            .finish_held(
                                appraiser,
                                &rental,
                                placed,
                                &accepted,
                                buyer_wallet.zip(evidence.buyer_wallet_init),
                                sent,
                            )
                            .await;
                    }
                    // X12.2: the evidence handoff needs the assigning connection.
                    let Some(mut connection) = self.held().remove(order) else {
                        return self.set(order, Phase::Stalled(placed));
                    };
                    let Some((certificate, record)) = self
                        .certify(
                            market,
                            appraiser,
                            &rental,
                            &delivery,
                            &evidence,
                            (registration, decision),
                        )
                        .await
                    else {
                        self.held().insert(*order, connection);
                        return;
                    };
                    // X12.2: the original evidence handoff with the pending certificate; only
                    // the daughter's exact digest acknowledgement lets the W4 invoice go. The next
                    // pass hands the same evidence off again, reconnecting if necessary.
                    let ack = connection
                        .post(
                            "/v1/sandbox/assign",
                            handoff_request(&delivery, &evidence, &record, &certificate),
                        )
                        .await;
                    if ack.is_none() && !connection.is_open() {
                        return;
                    }
                    self.held().insert(*order, connection);
                    if ack != Some(handoff_ack(&evidence.sha256(), &delivery.sha256())) {
                        return;
                    }
                    let call = sandbox::invoice_call(order, &certificate, &delivery.to_canonical());
                    let outcome = self.send(market, order, call).await;
                    if let Some(work) = self.state().work.get_mut(order) {
                        work.committed = Some(Box::new(rekey::Committed::new(
                            &delivery,
                            &evidence,
                            &record,
                            &certificate,
                        )));
                    }
                    self.set(
                        order,
                        Phase::Delivering {
                            placed,
                            delivery,
                            evidence,
                            decision,
                            sent: Some(outcome),
                        },
                    );
                }
            }
            Phase::Active {
                mut placed,
                ends_at,
                mut close,
            } => {
                // Extensions X12: a transport replacement of the live delivered daughter, only
                // while ACTIVE and before the paid end, and only with established original
                // continuity (Security Protocol S5); on the module route with the module
                // operator's proved recheck of the original order.
                let lost = self.state().work.get(order).is_none_or(|w| w.lost);
                if placed.is_none() {
                    if let Ok(Found::Placed(found)) = self.find(hosting, &rental).await {
                        placed = Some(*found);
                        self.set(
                            order,
                            Phase::Active {
                                placed: placed.clone(),
                                ends_at,
                                close,
                            },
                        );
                    }
                }
                if let Some(current) = placed.as_ref().filter(|_| !lost) {
                    if close.is_none() && market.now_s() < ends_at {
                        let recovered = self
                            .state()
                            .work
                            .get(order)
                            .is_some_and(|w| w.committed.is_some());
                        let moved = if recovered {
                            self.rekey(market, hosting, appraiser, &rental, current)
                                .await
                        } else {
                            self.recover(hosting, appraiser, &rental, current).await
                        };
                        if let Some(moved) = moved {
                            placed = Some(moved);
                            self.set(
                                order,
                                Phase::Active {
                                    placed: placed.clone(),
                                    ends_at,
                                    close,
                                },
                            );
                        }
                    }
                }
                // P19: a close that its wallet passed over has no effect and goes out anew.
                if close == Some(Outcome::Unknown)
                    && self.never_ran(market, order, "sandbox.close", None).await
                {
                    close = Some(Outcome::Refused);
                }
                // §5: the delivering seller submits the normal close after the paid end if needed.
                if close.is_none_or(|outcome| outcome == Outcome::Refused)
                    && market.now_s() >= ends_at
                {
                    // A block of the chain has to show the paid end and not the guest clock (M
                    // P13): the order refuses an earlier close, and the seller pays for each one.
                    // The next pass reads an unknown time or state again.
                    let Ok(chain_s) = market.newest_block_time().await else {
                        return;
                    };
                    if chain_s < ends_at {
                        return;
                    }
                    // An order that cannot pay its own storage rent runs no close. The seller pays
                    // nothing for it: the rental is over at its paid end and nothing waits for
                    // CLOSED.
                    let Ok(Some((balance, rent))) = market.funds(order).await else {
                        return;
                    };
                    let Some(owed) = rent.owed(chain_s + EXTERNAL_EXPIRE_S) else {
                        return;
                    };
                    if balance < owed {
                        // M D5: the module deletes the server itself, and only a CLOSED order
                        // takes a release call.
                        match placed.as_ref().map(|p| &p.placement) {
                            None => return,
                            Some(Placement::Module { .. }) => return self.cleaned(order),
                            Some(_) => {}
                        }
                        self.state().slots.closed(order);
                        return self.set(
                            order,
                            Phase::Cleanup {
                                placed,
                                created: false,
                                release: None,
                            },
                        );
                    }
                    if self.state().work.get(order).is_some_and(|work| {
                        work.needs_funding
                            && work
                                .closing_balance
                                .is_some_and(|(_, before)| balance <= before)
                    }) {
                        return;
                    }
                    let submitted = self.submit(market, order, sandbox::close_call(order)).await;
                    let outcome = submitted.outcome;
                    if let Some(work) = self.state().work.get_mut(order) {
                        work.closing_balance = submitted.nonce.map(|nonce| (nonce, balance));
                        work.needs_funding = false;
                    }
                    self.set(
                        order,
                        Phase::Active {
                            placed,
                            ends_at,
                            close: Some(outcome),
                        },
                    );
                }
            }
            Phase::Cleanup {
                placed,
                created,
                release,
            } => {
                self.clean(market, hosting, &rental, placed, created, release)
                    .await
            }
            Phase::Stalled(_) | Phase::Done => {}
        }
    }

    /// §§1, 3, 5: recover existing hosting obligations before reserving any new slot.
    /// Pending work restored here resumes on the next pass.
    async fn recover_slot(&self, hosting: &dyn Hosting, order: &A64) -> Result<bool, String> {
        #[cfg(feature = "test-certificates")]
        let checkpoint = self.state().work[order].checkpoint;
        let (delivered, closed, rental) = {
            let state = self.state();
            let work = &state.work[order];
            let rental = work.rental.clone();
            (work.delivered, work.closed, rental)
        };
        // Sandbox §5: a verified delivery fixes the paid end independently of
        // placement recovery. A hosting failure cannot make this order pending again.
        if let (Some(delivery), false) = (delivered, closed) {
            self.state().slots.restore(*order, Stage::Active);
            self.set(
                order,
                Phase::Active {
                    placed: None,
                    ends_at: delivery.ends_at,
                    close: None,
                },
            );
            return Ok(false);
        }
        let pending = !closed;
        let (stage, phase) = match self.find(hosting, &rental).await? {
            // Nothing holds the slot that a call of an earlier run held.
            Found::None if pending => {
                self.state().slots.release(order);
                return Ok(false);
            }
            Found::None => (Stage::Done, Phase::Done),
            // The order alone waits for that call; its slot is not another order's.
            Found::Unresolved => {
                self.state().slots.restore(*order, Stage::Provisioning);
                return Ok(true);
            }
            // Also a delivered rental, whose placement the route does not show yet.
            Found::Attempt | Found::Retired | Found::Failed(_) if !closed => {
                (Stage::Provisioning, Phase::Ordered)
            }
            Found::Placed(placed) if pending => (Stage::Provisioning, Phase::Placed(*placed)),
            // An attempt can still produce a resource even after the order closes.
            Found::Attempt | Found::Retired | Found::Failed(_) => (
                Stage::Cleanup,
                Phase::Cleanup {
                    placed: None,
                    created: true,
                    release: None,
                },
            ),
            Found::Placed(placed) => (
                Stage::Cleanup,
                Phase::Cleanup {
                    placed: Some(*placed),
                    created: false,
                    release: None,
                },
            ),
        };
        // Test builds: a restart loses the time of the reservation; the newest verified event of a
        // pending order is its creation.
        #[cfg(feature = "test-certificates")]
        if let Some((_, created)) = checkpoint {
            self.state().slots.reserved.insert(*order, created);
        }
        self.state().slots.restore(*order, stage);
        self.set(order, phase);
        Ok(pending)
    }

    /// §§2, 5: a verified delivery makes the rental active and a verified close stops it.
    fn apply_terminal(&self, order: &A64) {
        let Some((delivered, closed, phase)) = self
            .state()
            .work
            .get(order)
            .map(|work| (work.delivered, work.closed, work.phase.clone()))
        else {
            return;
        };
        if delivered.is_none() && !closed {
            return;
        }
        let placed_of = |phase: &Phase| match phase {
            Phase::Placed(p) | Phase::Stalled(p) | Phase::Preparing { placed: p, .. } => {
                Some(p.clone())
            }
            Phase::Delivering { placed, .. } => Some(placed.clone()),
            Phase::Active { placed, .. } => placed.clone(),
            _ => None,
        };
        let next = match phase {
            Phase::Active { .. } if !closed => return,
            Phase::Cleanup { .. } | Phase::Done => return,
            ref live => {
                if let (Some(d), false) = (delivered, closed) {
                    self.state().slots.delivered(order);
                    Phase::Active {
                        placed: placed_of(live),
                        ends_at: d.ends_at,
                        close: None,
                    }
                } else {
                    self.state().slots.closed(order);
                    Phase::Cleanup {
                        placed: placed_of(live),
                        created: matches!(
                            live,
                            Phase::Ordered | Phase::Active { placed: None, .. }
                        ),
                        release: None,
                    }
                }
            }
        };
        self.set(order, next);
    }

    /// §5 cleanup: a module rental recorded by R7 first receives release from the exact
    /// order; then the hosting route removes the exact resource and the slot is freed (§1).
    async fn clean(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        rental: &Rental,
        placed: Option<Placed>,
        created: bool,
        release: Option<Submission>,
    ) {
        let order = rental.order.order;
        let placed = match placed {
            Some(placed) => placed,
            None if !created => return self.cleaned(&order),
            None => match self.find(hosting, rental).await {
                Ok(Found::Placed(placed)) => *placed,
                Ok(Found::None) => return self.cleaned(&order),
                // §3, S8.3: an attempt that can still produce a resource leaves the slot charged
                // until the route confirms its disposal, also when it has no placement.
                Ok(Found::Attempt | Found::Retired | Found::Failed(_)) => {
                    if hosting.clean(rental, None).await == Ok(true) {
                        self.cleaned(&order);
                    }
                    return;
                }
                Ok(Found::Unresolved) | Err(_) => return,
            },
        };
        if let (
            Placement::Module {
                module_operator,
                order: r2,
                ..
            },
            Some(_),
        ) = (&placed.placement, &placed.lineage)
        {
            // §5: R7 deletes only after the committed release, so the deletion waits for the
            // order's verified `release_requested`. A definitive refusal permits another send.
            // An accepted send or one with an unknown outcome is still awaiting its native result,
            // unless its wallet passed it over (P19).
            let request = SandboxReleaseDaughter {
                operator: *module_operator,
                order: *r2,
            };
            let committed = {
                let state = self.state();
                let work = state.work.get(&order);
                work.is_some_and(|work| work.released.contains(&request))
            };
            if !committed {
                if let Some(original) = release.as_ref().filter(|r| r.outcome != Outcome::Refused) {
                    let unconsumed = match original.status.as_ref() {
                        Some((node, hash)) => market.not_consumed(node, hash).await,
                        None => false,
                    };
                    let unknown = original.outcome == Outcome::Unknown;
                    let method = "sandbox.release_daughter";
                    if !unconsumed
                        && !(unknown && self.never_ran(market, &order, method, None).await)
                    {
                        return;
                    }
                }
                // S8.4: an unknown storage state is not a paid one; nothing is sent.
                let Ok(Some(rent)) = market.rent(&order).await else {
                    return;
                };
                let Some(storage) = rent.reserve(market.now_s(), &self.inputs.storage) else {
                    return;
                };
                let call = sandbox::release_call(&order, &request, storage);
                let submission = self.submit(market, &order, call).await;
                self.set(
                    &order,
                    Phase::Cleanup {
                        placed: Some(placed),
                        created,
                        release: Some(submission),
                    },
                );
                return;
            }
        }
        let what = format!("the cleanup of {}", hex::encode(order));
        let cleaned = hosting.clean(rental, Some(&placed)).await;
        match self.waits.note(&what, cleaned) {
            Ok(true) => self.cleaned(&order),
            _ => self.set(
                &order,
                Phase::Cleanup {
                    placed: Some(placed),
                    created,
                    release,
                },
            ),
        }
    }

    fn cleaned(&self, order: &A64) {
        self.state().slots.cleaned(order);
        self.set(order, Phase::Done);
    }

    /// The held assigning connections.
    fn held(&self) -> std::sync::MutexGuard<'_, BTreeMap<A64, Box<dyn Connection>>> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the rental's phase; a held assigning connection ends with `Preparing` and
    /// `Delivering`.
    fn set(&self, order: &A64, phase: Phase) {
        if !matches!(phase, Phase::Preparing { .. } | Phase::Delivering { .. }) {
            self.held().remove(order);
        }
        if let Phase::Stalled(_) = phase {
            println!(
                "{}",
                serde_json::json!({"stalled":{"order":hex::encode(order),"error":"the assigned daughter's connection is lost or its answer does not hold"}})
            );
        }
        if let Some(work) = self.state().work.get_mut(order) {
            work.phase = phase;
        }
    }

    /// The hosting route's answer about the rental; the log names a missing one.
    async fn find(&self, hosting: &dyn Hosting, rental: &Rental) -> Result<Found, String> {
        let what = format!("the hosting of {}", hex::encode(rental.order.order));
        self.waits.note(&what, hosting.find(rental).await)
    }

    /// Interfaces §2: the parent's addresses for BYOP, none for other Terms.
    fn parent_addresses(&self, order: &VerifiedOrder) -> &[String] {
        if order.terms.byop {
            &self.inputs.parent_addresses
        } else {
            &[]
        }
    }

    /// §2, step 4: "Recheck current PENDING before spending": the order's own verified events
    /// read in this pass show neither delivery nor close.
    fn pending(&self, order: &A64) -> bool {
        let state = self.state();
        state
            .work
            .get(order)
            .is_some_and(|w| w.delivered.is_none() && !w.closed)
            && state.slots.may_spend(order)
    }

    /// §3, Interfaces §4.2: on one connection, the fresh Boot challenge and its appraisal, then the
    /// assignment co-signed by the allocation authority and the measured parent.
    async fn exchange(
        &self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
    ) -> Exchange {
        let order = &rental.order;
        let (network, seller_wallet) = (self.inputs.release.network, self.inputs.seller_wallet);
        let release = self.inputs.manifest.release_id;
        // Security Protocol S4: the parent signs one Assignment of an order and may have signed
        // this one, so no other follows it.
        let unsigned = |work: &Work| work.unsigned.is_some();
        if self.state().work.get(&order.order).is_some_and(unsigned) {
            if !self.pending(&order.order) || !current_epoch(market, placed).await {
                return Exchange::Again;
            }
            return self.assign(market, appraiser, rental, placed).await;
        }
        let connected = self.connect(hosting, rental, &placed.endpoint);
        let Some(mut connection) = connected.await else {
            return Exchange::Again;
        };
        let spki = connection.spki_sha256();
        let boot_challenge = challenge();
        let Some(response) = connection
            .post(
                "/v1/sandbox/attest",
                daughter::boot_request(&boot_challenge),
            )
            .await
        else {
            return Exchange::Again;
        };
        let scope = BootScope {
            network,
            placement: placed.placement.clone(),
            release,
            profile: order.terms.profile,
            endpoint: placed.endpoint,
            spki_sha256: spki,
        };
        let Some(boot) = daughter::check_boot(
            &response,
            &boot_challenge,
            &scope,
            appraiser,
            placed.lineage.as_ref(),
        ) else {
            return Exchange::Again;
        };
        // Extensions X12: the parent records its original Boot appraisal at the actual
        // verification, at the order's newest verified block.
        let Some(boot_view) = self
            .state()
            .work
            .get(&order.order)
            .and_then(|w| w.checkpoint)
            .and_then(|(block, _)| appraiser.view(&block))
        else {
            return Exchange::Again;
        };
        // The Boot exchange took time: read the order again before the assignment.
        if !self.read_events(market, &order.order).await || !self.pending(&order.order) {
            return Exchange::Again;
        }
        let Some(assign_challenge) = connection
            .post(
                "/v1/sandbox/assign",
                scope_request(order, &seller_wallet, None),
            )
            .await
            .and_then(|r| one_hex(&r, "challenge"))
        else {
            return Exchange::Again;
        };
        let salt = challenge();
        let assignment = Assignment {
            network,
            allocation: placed.placement.sha256(),
            boot_sha256: boot.record.sha256(),
            lease: order.order,
            terms_sha256: order.terms_sha256,
            challenge: assign_challenge,
            seller_wallet,
            parent_addresses_sha256: sandbox_records::parent_addresses_sha256(
                self.parent_addresses(order),
                &salt,
            ),
        };
        if !current_epoch(market, placed).await {
            return Exchange::Again;
        }
        let Some(assignment_signature) = hosting.co_sign(placed, &assignment).await else {
            return Exchange::Again;
        };
        let accepted = Accepted {
            boot,
            boot_view,
            assignment,
            parent_signature: [0; 64],
            assignment_signature,
            spki,
        };
        self.held().insert(order.order, connection);
        if let Some(work) = self.state().work.get_mut(&order.order) {
            work.unsigned = Some((Box::new(accepted), salt));
        }
        self.assign(market, appraiser, rental, placed).await
    }

    /// S4: the original co-signed facts with a current decision, also when
    /// rebuilding the measured core's volatile record after a restart.
    async fn sign_assignment(
        &self,
        market: &dyn Market,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
        accepted: &Accepted,
        (parent_addresses, salt): (Vec<String>, [u8; 32]),
    ) -> Option<[u8; 64]> {
        let order = &rental.order;
        let assignment_pubkey = match (&accepted.boot.record.key, &placed.lineage) {
            (BootKey::AssignmentPubkey(key), None) => *key,
            (BootKey::MachineIdSha256(_), Some(lineage)) => lineage.ordering_signer,
            _ => return None,
        };
        // S2, S4: this decision, and the delivery's after it, is not before that registration.
        let (decision, order_init) = self
            .decided_at(market, &order.order)
            .await
            .and_then(|decided| self.decision(appraiser, order, decided))?;
        let request = sandbox::sign_assignment_request(
            &order.order,
            &AssignmentData {
                decision,
                order_init,
                lease_nonce: order.nonce,
                boot: accepted.boot.record.clone(),
                challenge: accepted.assignment.challenge,
                parent_addresses,
                salt,
                assignment_pubkey,
                assignment_signature: accepted.assignment_signature,
            },
        );
        market
            .sign(request)
            .await
            .and_then(|r| sandbox::signed_assignment(&r))
    }

    /// Security Protocol S4, Interfaces §4.2: the parent's signature over the co-signed
    /// Assignment of the held connection, asked for again on a later pass while its answer is
    /// missing, then the submission of the Assignment and the Session.
    async fn assign(
        &self,
        market: &dyn Market,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
    ) -> Exchange {
        let order = &rental.order;
        let unsigned = |work: &Work| work.unsigned.clone();
        let unsigned = self.state().work.get(&order.order).and_then(unsigned);
        let Some((mut accepted, salt)) = unsigned else {
            return Exchange::Again;
        };
        if let Some(saved) = market.assignments().get(&order.order) {
            return self.submit_assignment(market, order.order, saved).await;
        }
        let addresses = self.parent_addresses(order);
        let Some(parent_signature) = self
            .sign_assignment(
                market,
                appraiser,
                rental,
                placed,
                &accepted,
                (addresses.to_vec(), salt),
            )
            .await
        else {
            return Exchange::Again;
        };
        accepted.parent_signature = parent_signature;
        let submission = submit_request(
            &accepted.assignment,
            &parent_signature,
            &accepted.assignment_signature,
            self.parent_addresses(order),
            &salt,
        );
        let saved = PendingAssignment {
            accepted,
            body: submission,
            addresses: addresses.to_vec(),
            salt,
            funding: None,
        };
        market
            .assignments()
            .0
            .lock()
            .unwrap()
            .insert(order.order, saved.clone());
        self.submit_assignment(market, order.order, saved).await
    }

    async fn submit_assignment(
        &self,
        market: &dyn Market,
        order: A64,
        saved: PendingAssignment,
    ) -> Exchange {
        if !market.save_assignments().await {
            return Exchange::Again;
        }
        let Some(mut connection) = self.held().remove(&order) else {
            return Exchange::Stalled;
        };
        let PendingAssignment {
            accepted,
            body: submission,
            ..
        } = saved;
        let submitted = connection.post("/v1/sandbox/assign", submission).await;
        match submitted.as_deref() {
            Some(b"{}") => {}
            None if connection.is_open() => {
                self.held().insert(order, connection);
                return Exchange::Again;
            }
            // A lost reply can hide a consumed challenge. Resume only this
            // signed submission, even when the daughter never received it.
            None => {}
            _ => return Exchange::Stalled,
        }
        if let Some(work) = self.state().work.get_mut(&order) {
            work.unsigned = None;
        }
        Exchange::Assigned(accepted, connection)
    }

    /// §3: the Session after the accepted assignment. Without inference it is the final one.
    /// Security Protocol S8.2: with it the provisional Session proves only the key preparation; its
    /// inference wallet key is the one the seller funds.
    async fn prepare(
        &self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: Placed,
        accepted: Box<Accepted>,
    ) {
        let order = &rental.order;
        if order.terms.inference.is_none() {
            return self
                .finish_held(appraiser, rental, placed, &accepted, None, None)
                .await;
        }
        // S2: while the verifier's policy cannot be read no Session is asked for.
        let checkpoint = self
            .state()
            .work
            .get(&order.order)
            .and_then(|w| w.checkpoint);
        if checkpoint.is_none_or(|(block, _)| appraiser.view(&block).is_none()) {
            return;
        }
        let Some(mut connection) = self.held().remove(&order.order) else {
            return self.set(&order.order, Phase::Stalled(placed));
        };
        let prepare_challenge = challenge();
        let Some(prepared) = connection
            .post(
                "/v1/sandbox/attest",
                scope_request(
                    order,
                    &self.inputs.seller_wallet,
                    Some((&prepare_challenge, "prepare")),
                ),
            )
            .await
            .and_then(|r| daughter::attest_response::<Session>(&r, &prepare_challenge))
        else {
            return self.unanswered(&order.order, connection);
        };
        match prepared.record.inference {
            Some(i)
                if matches!(i.buyer_wallet,sandbox_records::BuyerWalletIdentity::Stable{wallet_id,operational_key,generation:1} if wallet_id==crate::daughter_chain::session_wallet_id(&order.payer,&order.order) && operational_key!=[0;32])
                    && self.session_holds(appraiser, &placed, &accepted, &prepared)
                    && Some(i.inference_policy_sha256) == order.terms.inference_policy_sha256() =>
            {
                self.set(
                    &order.order,
                    Phase::Preparing {
                        placed,
                        accepted,
                        buyer_identity: stable_signer(i.buyer_wallet),
                        funded: None,
                    },
                );
                self.held().insert(order.order, connection);
            }
            _ => self.set(&order.order, Phase::Stalled(placed)),
        }
    }

    /// Interfaces §4.2: a closed connection is replaced on the next pass.
    fn unanswered(&self, order: &A64, connection: Box<dyn Connection>) {
        if connection.is_open() {
            self.held().insert(*order, connection);
        }
    }

    /// §3, Extensions X12.2: `finish` on the held assigning connection. The prepared Delivery is
    /// pending with `sent`, the outcome of the invoice it replaces, if any.
    async fn finish_held(
        &self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: Placed,
        accepted: &Accepted,
        buyer_wallet: Option<BuyerProof>,
        sent: Option<Outcome>,
    ) {
        let order = &rental.order.order;
        let Some(mut connection) = self.held().remove(order) else {
            return self.set(order, Phase::Stalled(placed));
        };
        match self
            .finish(
                appraiser,
                rental,
                &placed,
                connection.as_mut(),
                accepted,
                buyer_wallet,
            )
            .await
        {
            // The daughter gave no Session, as while it has not seen the wallet Init yet.
            None => self.unanswered(order, connection),
            Some(Exchange::Prepared(prepared)) => {
                let (delivery, evidence, decision) = *prepared;
                self.set(
                    order,
                    Phase::Delivering {
                        placed,
                        delivery: Box::new(delivery),
                        evidence: Box::new(evidence),
                        decision,
                        sent,
                    },
                );
                self.held().insert(*order, connection);
            }
            Some(_) => self.set(order, Phase::Stalled(placed)),
        }
    }

    /// §3, Interfaces §4.2: the final Session of purpose `delivery` on the assigning connection,
    /// the retained original evidence and the Delivery the seller checks before signing; with
    /// inference, the Session's wallet key and the verified wallet Init (Security Protocol
    /// S8.2). `None` when the daughter gave no Session, or when the verifier's policy could not be
    /// read: without it no Session is asked for or judged (S2).
    async fn finish(
        &self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
        connection: &mut dyn Connection,
        accepted: &Accepted,
        buyer_wallet: Option<BuyerProof>,
    ) -> Option<Exchange> {
        let order = &rental.order;
        let seller_wallet = self.inputs.seller_wallet;
        // Extensions X12, Security Protocol S4: the Session view is of the order decision
        // checkpoint the LEASE_DELIVERED Decision names.
        let decision = self.state().work.get(&order.order)?.checkpoint?;
        let session_view = appraiser.view(&decision.0)?;
        let session_challenge = challenge();
        let session = connection
            .post(
                "/v1/sandbox/attest",
                scope_request(
                    order,
                    &seller_wallet,
                    Some((&session_challenge, "delivery")),
                ),
            )
            .await
            .and_then(|r| daughter::attest_response::<Session>(&r, &session_challenge))?;
        if !self.session_holds(appraiser, placed, accepted, &session)
            || session.record.inference.is_some_and(|i|!matches!(i.buyer_wallet,sandbox_records::BuyerWalletIdentity::Stable{wallet_id,operational_key,generation:1} if wallet_id==crate::daughter_chain::session_wallet_id(&order.payer,&order.order) && operational_key!=[0;32]))
 || session.record.inference.and_then(|i|stable_signer(i.buyer_wallet))
                != buyer_wallet.map(|(key, _)| key)
        {
            return Some(Exchange::Stalled);
        }
        let evidence = DeliveryEvidence {
            boot: accepted.boot.clone(),
            boot_view: accepted.boot_view.clone(),
            session_view,
            assignment: accepted.assignment.clone(),
            parent_signature: accepted.parent_signature,
            assignment_signature: accepted.assignment_signature,
            session: session.clone(),
            buyer_wallet_init: buyer_wallet.map(|(_, init)| init),
            module: placed.lineage.as_ref().map(|l| ModuleEvidence {
                certification: l.certification,
                recording: l.recording,
                machine: l.machine,
            }),
        };
        let delivery = Delivery {
            manifest: session.record,
            attestation_challenge: session_challenge,
            evidence_sha256: evidence.sha256(),
        };
        if sandbox::check_delivery(&delivery, order, &self.inputs.release, &seller_wallet).is_err()
        {
            return Some(Exchange::Stalled);
        }
        Some(Exchange::Prepared(Box::new((delivery, evidence, decision))))
    }

    /// §2, step 3: withhold when the current balance or storage debt is unknown.
    async fn funded(&self, market: &dyn Market, order: &VerifiedOrder) -> bool {
        let Ok(Some((balance, storage))) = market.funds(&order.order).await else {
            return false;
        };
        sandbox::funded(order.rent, balance, &storage, market.now_s())
    }

    /// §3 "Verify Session attestation, actual enforceable resources ... complete retrievable
    /// delivery bundle", Interfaces §§2-3: the stage-1 appraisal of the Session of this placement,
    /// bound to the appraised Boot, the submitted Assignment, this connection and the release's
    /// artifacts of the requested profile.
    fn session_holds(
        &self,
        appraiser: &dyn Appraiser,
        placed: &Placed,
        accepted: &Accepted,
        session: &AttestationOpening<Session>,
    ) -> bool {
        let manifest = &self.inputs.manifest;
        let record = &session.record;
        let artifacts = manifest
            .profiles
            .iter()
            .find(|entry| entry.profile == record.profile)
            .map(|entry| entry.artifacts);
        daughter::appraised(
            appraiser,
            session,
            STAGE_SESSION,
            &manifest.release_id,
            &placed.placement,
        )
        .is_some()
            && record.daughter_release == manifest.release_id
            && record.boot_sha256 == accepted.boot.record.sha256()
            && record.assignment_sha256 == accepted.assignment.sha256()
            && record.tls_spki_sha256 == accepted.spki
            && artifacts == Some(record.artifacts)
    }

    /// Security Protocol S2, S4: the exact W4 registration of the seller's proved current
    /// `tee.registration_v2`, and the decision checkpoint of `order` under it: the block of the
    /// order's newest verified event, or the registration's own block when that is later.
    async fn decided_at(&self, market: &dyn Market, order: &A64) -> Option<Registered> {
        let wallet = self.inputs.seller_wallet;
        let (registration, block) = market.registration(&wallet).await?;
        let mut state = self.state();
        let checkpoint = state.work.get_mut(order)?.checkpoint.as_mut()?;
        if checkpoint.1 < block.1 {
            *checkpoint = block;
        }
        Some((registration, *checkpoint))
    }

    /// §4, Security Protocol S4: the LEASE_DELIVERED certificate of the measured parent for the
    /// order decision checkpoint under the current registration, and the Decision it was signed
    /// for; `None` when the parent did not sign.
    async fn certify(
        &self,
        market: &dyn Market,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        delivery: &Delivery,
        evidence: &DeliveryEvidence,
        decided: Registered,
    ) -> Option<([u8; sbc3::CERT_LEN], Decision)> {
        let order = &rental.order.order;
        let (mut decision, order_init) = self.decision(appraiser, &rental.order, decided)?;
        // S4: the Session's evidence again immediately before the certificate; S3: its end is a
        // cutoff too.
        let daughter = daughter::appraised(
            appraiser,
            &evidence.session,
            STAGE_SESSION,
            &self.inputs.manifest.release_id,
            &evidence.boot.record.placement,
        )?;
        decision.authority_until = decision.authority_until.min(daughter.collateral_expires_at);
        let data = LeaseDelivered {
            decision,
            order_init,
            lease_nonce: rental.order.nonce,
            delivery: delivery.clone(),
            evidence: evidence.clone(),
        };
        let expected = Expected {
            network: self.inputs.release.network,
            order: *order,
            seller_wallet: self.inputs.seller_wallet,
            seller_pubkey: self.inputs.seller_wallet_id,
            digest: delivery.sha256(),
        };
        let response = market
            .sign(sandbox::sign_delivered_request(order, &data))
            .await?;
        let certificate = sandbox::signed_certificate(&response, &expected)?;
        Some((certificate, decision))
    }

    /// Security Protocol S4: the Decision of `order` at its checkpoint under the seller's proved
    /// current registration, and the OrderInit it names; `None` while a fact of it is not
    /// established.
    fn decision(
        &self,
        appraiser: &dyn Appraiser,
        order: &VerifiedOrder,
        (registration, (block_id, checkpoint_time)): Registered,
    ) -> Option<(Decision, sandbox_records::OrderInitV2)> {
        let release_id = registration[65..97].try_into().ok()?;
        let expires_at = sbc3::Registration(registration).expires_at();
        let decision = Decision {
            block_id,
            order_init_hash: order.init_hash,
            terms_sha256: order.terms_sha256,
            checkpoint_time,
            // S4: the minimum known applicable exclusive authority cutoff.
            authority_until: appraiser.authority_until(&release_id, expires_at)?,
            registration,
        };
        let order_init = OrderInit {
            network: self.inputs.release.network,
            market_package_vector: self.inputs.release.market_package_vector,
            terms: order.terms.clone(),
        };
        Some((
            decision,
            sandbox_records::OrderInitV2 {
                funding_wallet: order.funding_wallet.clone(),
                order: order_init,
            },
        ))
    }

    async fn send(&self, market: &dyn Market, rental: &A64, call: WalletCall) -> Outcome {
        self.submit(market, rental, call).await.outcome
    }

    /// P19: the last `method` sent to `account` never ran and never will: the seller wallet passed
    /// it over. The proved answer is kept, so the complete read is made once for each call.
    async fn never_ran(
        &self,
        market: &dyn Market,
        account: &A64,
        method: &str,
        created: Option<u64>,
    ) -> bool {
        let last = {
            let sent = self.sent.lock().unwrap();
            let mut calls = sent.iter().rev();
            let last = calls.find(|(_, s)| s.to == *account && s.method == method);
            last.map(|(nonce, s)| (*nonce, s.from, s.executed))
        };
        let Some((nonce, from, mut executed)) = last else {
            // S8.2, W1: the snapshot may precede the send. Read the complete
            // seller history from the verified creation only after all earlier signed messages expired.
            let Some(since) = created else {
                return false;
            };
            let started = *self.started.get_or_init(|| market.now_s());
            return market
                .newest_block_time()
                .await
                .is_ok_and(|at| at > started.saturating_add(EXTERNAL_EXPIRE_S))
                && market
                    .funded_before(&self.inputs.seller_wallet, account, since)
                    .await
                    == Ok(false);
        };
        if executed.is_none() {
            let wallet = self.inputs.seller_wallet;
            let ran = market.executed(&wallet, (nonce, account), from).await;
            executed = ran.unwrap_or(None);
            if let Some(sent) = self.sent.lock().unwrap().get_mut(&nonce) {
                sent.executed = executed;
            }
        }
        executed == Some(false)
    }

    /// W1, M G11: sends `call` and keeps it by its ingress nonce.
    async fn submit(&self, market: &dyn Market, rental: &A64, call: WalletCall) -> Submission {
        let authorized = self.state().work.get(rental).map_or(0, |w| w.authorized);
        let fuel = crate::sandbox_fuel(&call.method, authorized);
        let sent = Sent {
            fuel,
            rental: *rental,
            to: call.to,
            method: call.method.clone(),
            from: market.now_s().saturating_sub(EXTERNAL_EXPIRE_S),
            executed: None,
        };
        let submission = market.send_with_fuel(call, fuel).await;
        if let Some(nonce) = submission.nonce {
            self.sent.lock().unwrap().insert(nonce, sent);
        }
        submission
    }
}

/// The historical lineage of a module placement, read again before a new authority, so a
/// qualifying subsequent recheck can restore current epoch authority without a new purchase;
/// `None` while it does not read as the same delivery. The direct route has none.
async fn refreshed(hosting: &dyn Hosting, rental: &Rental, placed: Placed) -> Option<Placed> {
    if placed.lineage.is_none() {
        return Some(placed);
    }
    let Ok(Found::Placed(fresh)) = hosting.find(rental).await else {
        return None;
    };
    let same = fresh.placement == placed.placement
        && fresh.endpoint == placed.endpoint
        && fresh.lineage.as_ref().map(|l| l.answer_sha256)
            == placed.lineage.as_ref().map(|l| l.answer_sha256);
    same.then_some(*fresh)
}

/// K4, S3: the latest accepted module answer of `placed` carries the current Nitro epoch.
async fn current_epoch(market: &dyn Market, placed: &Placed) -> bool {
    match &placed.lineage {
        Some(l) => market.current_nitro_epoch().await == Some(l.current_nitro_epoch),
        None => true,
    }
}

/// The seller program's Sandbox run: a pass every 5 s, once per block production time while a
/// rental is under way or a read had no answer, and at once after a pass that took longer (M 3.1).
/// Each rental acts in its own future; one that waits for its
/// machine goes on beside the next passes.
pub async fn run(
    lifecycle: Lifecycle,
    market: &dyn Market,
    hosting: &dyn Hosting,
    authorization: &dyn Authorization,
) {
    let life = &lifecycle;
    let mut busy = BTreeSet::new();
    let mut rentals = FuturesUnordered::new();
    loop {
        let started = tokio::time::Instant::now();
        let appraiser = authorization.appraiser().await;
        let (orders, admit) = life.pass(market, hosting, &busy).await;
        for order in orders {
            busy.insert(order);
            let appraiser = appraiser.clone();
            rentals.push(async move {
                life.advance(market, hosting, &*appraiser, &order, admit)
                    .await;
                order
            });
            life.settled(&mut rentals, &mut busy).await;
        }
        let pause = if admit && !life.under_way() {
            crate::network::IDLE_VIEW
        } else {
            market.block_production()
        };
        let pause = tokio::time::sleep_until(started + pause);
        tokio::pin!(pause);
        loop {
            tokio::select! {
                biased;
                () = &mut pause => break,
                Some(order) = rentals.next() => busy.remove(&order),
            };
        }
        life.settled(&mut rentals, &mut busy).await;
    }
}

fn daughter_of(order: &A64) -> String {
    format!("the daughter of {}", hex::encode(order))
}

/// 32 fresh random bytes: a challenge, or the salt of the parent's addresses (Interfaces §2).
fn challenge() -> [u8; 32] {
    let mut challenge = [0; 32];
    OsRng.fill_bytes(&mut challenge);
    challenge
}

/// Interfaces §4.2: `{lease,seller_wallet,terms_sha256}` of the assign challenge request, or with
/// a challenge and its purpose (`prepare` or `delivery`) the stage-1 attest request
/// `{challenge,lease,purpose,seller_wallet,stage,terms_sha256}`.
fn scope_request(
    order: &VerifiedOrder,
    seller_wallet: &A64,
    session: Option<(&[u8; 32], &str)>,
) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    if let Some((challenge, _)) = session {
        canon::hex(w.key("challenge"), challenge);
    }
    canon::hex(w.key("lease"), &order.order);
    if let Some((_, purpose)) = session {
        canon::string(w.key("purpose"), purpose);
    }
    canon::hex(w.key("seller_wallet"), seller_wallet);
    if session.is_some() {
        canon::string(w.key("stage"), "session");
    }
    canon::hex(w.key("terms_sha256"), &order.terms_sha256);
    w.end();
    o
}

/// Extensions X12.2: the pending delivery variant of `/v1/sandbox/assign`,
/// `{certificate:X187,decision,delivery,evidence}`.
fn handoff_request(
    delivery: &Delivery,
    evidence: &DeliveryEvidence,
    decision: &Decision,
    certificate: &[u8; sbc3::CERT_LEN],
) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::hex(w.key("certificate"), certificate);
    decision.encode(w.key("decision"));
    delivery.encode(w.key("delivery"));
    evidence.encode(w.key("evidence"));
    w.end();
    o
}

/// Extensions X12.2: the exact acknowledgement `{delivery_sha256,evidence_sha256}`.
pub fn handoff_ack(evidence_sha256: &[u8; 32], delivery_sha256: &[u8; 32]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::hex(w.key("delivery_sha256"), delivery_sha256);
    canon::hex(w.key("evidence_sha256"), evidence_sha256);
    w.end();
    o
}

/// Interfaces §4.2: the assign submission
/// `{assignment,assignment_signature,parent_addresses,parent_signature,salt}`.
fn submit_request(
    assignment: &Assignment,
    parent: &[u8; 64],
    co_signer: &[u8; 64],
    parent_addresses: &[String],
    salt: &[u8; 32],
) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    assignment.encode(w.key("assignment"));
    canon::hex(w.key("assignment_signature"), co_signer);
    canon::array(w.key("parent_addresses"), parent_addresses, |o, a| {
        canon::string(o, a)
    });
    canon::hex(w.key("parent_signature"), parent);
    canon::hex(w.key("salt"), salt);
    w.end();
    o
}

/// The exact one-member response `{name:X32}`.
fn one_hex(response: &[u8], name: &str) -> Option<[u8; 32]> {
    let mut r = Reader::new(response).ok()?;
    let mut o = r.obj().ok()?;
    let value = o.key(name).ok()?.hex::<32>().ok()?;
    o.end().ok()?;
    r.finish().ok()?;
    Some(value)
}

#[path = "sandbox_rekey.rs"]
mod rekey;

#[cfg(test)]
#[path = "sandbox_run_tests.rs"]
mod tests;

fn stable_signer(identity: sandbox_records::BuyerWalletIdentity) -> Option<([u8; 32], [u8; 32])> {
    let sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id,
        operational_key,
        generation: 1,
    } = identity
    else {
        return None;
    };
    Some((wallet_id, operational_key))
}
