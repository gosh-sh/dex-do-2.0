//! GOSH Sandbox §§1-5: the seller program's run of the funded orders whose Terms select this
//! seller, from the verified `tee.sandbox.order_created` through its daughter's measured delivery
//! to the actual cleanup that frees its local slot. An order that selects another seller is never
//! provisioned.
//!
//! One [`Lifecycle::step`] reads the new verified orders and each watched order's own verified
//! events (§§2, 5), then advances every rental by at most one expensive action. Nothing is
//! kept outside memory: after a restart the same slots are reconstructed from the verified
//! chain history and the authenticated hosting state (§1). A paid or expensive action is repeated
//! only after its proven refusal; an unknown outcome never starts a second one (§§1-3, P19).
#![forbid(unsafe_code)]

use crate::daughter::{self, Appraiser, BootScope};
use crate::daughter_chain::Lineage;
use crate::sandbox::{
    self, AssignmentData, Event, Expected, Outcome, Registered, Rent, Skip, Slots, Stage,
    VerifiedOrder,
};
use crate::state::EXTERNAL_EXPIRE_S;
use crate::WalletCall;
use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use sandbox_records::canon::{self, Origin, Reader};
use sandbox_records::sbc3::{self, STAGE_SESSION};
use sandbox_records::{
    AppraisalView, Assignment, AttestationOpening, Boot, BootKey, Checkpoint, DaughterManifest,
    Decision, Delivery, DeliveryEvidence, LeaseDelivered, ModuleEvidence, NetworkRelease,
    OrderInit, Placement, Record, SandboxConfigure, SandboxReleaseDaughter, Session, A64,
};
use std::collections::BTreeMap;
use std::time::Duration;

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

/// The chain and the measured signer, as the seller program reaches them.
#[async_trait]
pub trait Market: Send + Sync {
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
    /// P19: the original message left its accepting node's queue without being consumed.
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        false
    }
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
    /// wallet's proved current `tee.registration`, and the block of that event; `None` without
    /// one.
    async fn registration(&self, wallet: &A64) -> Option<Registered>;
    /// Interfaces §4.3 buyer_wallet_init, Security Protocol S8.2: the VM's successful Init of
    /// the canonical K1 inference wallet of `key` from its external deploy signed with that key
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
    /// The exact body of a successful `POST` of `body` to `path`.
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>>;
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
    /// (the direct renter's assignment key or the dedicated ordering wallet's key).
    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]>;
    /// §5, Security Protocol S8.3: stops the exact rental with its own hosting authority;
    /// `Ok(true)` once its absence is confirmed. An attempt has no placement yet.
    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String>;
    /// Interfaces §4.2: a TLS connection to the daughter at `endpoint`.
    async fn connect(&self, endpoint: &Origin) -> Option<Box<dyn Connection>>;
}

/// The fixed inputs of the run: the approved release and daughter manifest (Interfaces §3) and
/// the seller's identity.
pub struct Inputs {
    pub release: NetworkRelease,
    pub manifest: DaughterManifest,
    pub seller_wallet: A64,
    pub seller_pubkey: [u8; 32],
    /// The parent's actual reachable public control-plane IP literals, canonical, sorted and
    /// unique: the measured CVM's public TLS address (T §8.1). A BYOP Assignment carries them
    /// in its signed parent_addresses (GOSH Sandbox §5 "Customer BYOP", Interfaces §2).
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
    /// The daughter may hold this seller's assignment on a lost connection: no new assignment
    /// and no delivery (Interfaces §4.2 "Replay does not create another assignment").
    Stalled(Placed),
    /// Security Protocol S8.2, inference only: the daughter accepted the assignment and its
    /// provisional Session names the inference wallet key; the seller funds the wallet's
    /// address once, then waits for the daughter's own wallet Init before the final Session on
    /// the held assigning connection.
    Preparing {
        placed: Placed,
        accepted: Box<Accepted>,
        buyer_wallet_pubkey: [u8; 32],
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

/// The assignment a daughter accepted on the connection the seller holds (Interfaces §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Accepted {
    boot: AttestationOpening<Boot>,
    /// Extensions X12: the original historical appraisal of `boot`.
    boot_view: AppraisalView,
    assignment: Assignment,
    parent_signature: [u8; 64],
    assignment_signature: [u8; 64],
    spki: [u8; 32],
}

struct Work {
    rental: Rental,
    phase: Phase,
    after: Option<String>,
    /// The latest verified `lease_delivered` and whether `lease_closed` was verified.
    delivered: Option<sandbox::Delivered>,
    closed: bool,
    /// The module releases whose committed `release_requested` was verified (§5).
    released: Vec<SandboxReleaseDaughter>,
    /// Security Protocol S3, S4: the block id and block time in seconds of the newest verified
    /// event of the order, or of the seller's later registration while the order is pending: the
    /// order decision checkpoint of the next signing.
    checkpoint: Option<([u8; 32], u64)>,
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
    to: A64,
    method: String,
    /// The guest time from which its execution is looked for (`Market::executed`).
    from: u64,
    /// P19: whether the wallet executed it, once proved.
    executed: Option<bool>,
}

/// The seller's Sandbox run (§§1-5).
pub struct Lifecycle {
    inputs: Inputs,
    slots: Slots,
    /// The seller's committed service configuration, its newest verified `configured`.
    config: Option<SandboxConfigure>,
    /// The cursor of the service's `configured` reads.
    configured: Option<String>,
    after: Option<String>,
    /// The cursor of the seller wallet's `tee.call.failed` reads.
    failures: Option<String>,
    /// M G11: each call sent, by its W1 ingress nonce.
    sent: std::sync::Mutex<BTreeMap<u64, Sent>>,
    work: BTreeMap<A64, Work>,
    /// The assigning connection of each `Preparing` rental: the final Session is attested on it
    /// (Interfaces §4.2). It is not kept across a restart.
    connections: std::sync::Mutex<BTreeMap<A64, Box<dyn Connection>>>,
}

/// What the delivery exchange with a daughter ended in.
enum Exchange {
    /// Nothing was assigned: the exchange may run again.
    Again,
    /// The assignment may have been consumed without a Delivery.
    Stalled,
    /// Inference: the accepted assignment, the appraised inference wallet key of the
    /// provisional Session and the assigning connection (Security Protocol S8.2).
    Preparing(Box<Accepted>, [u8; 32], Box<dyn Connection>),
    /// The Delivery, its evidence and the decision checkpoint of the Session view.
    Prepared(Box<(Delivery, DeliveryEvidence, ([u8; 32], u64))>),
}

impl Lifecycle {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            slots: Slots::default(),
            inputs,
            config: None,
            configured: None,
            after: None,
            failures: None,
            sent: Default::default(),
            work: BTreeMap::new(),
            connections: Default::default(),
        }
    }

    /// The committed service configuration this run applies, if any (§1).
    pub fn config(&self) -> Option<SandboxConfigure> {
        self.config
    }

    /// The slots held (§1).
    pub fn used(&self) -> u64 {
        self.slots.used()
    }

    pub fn stage(&self, order: &A64) -> Option<Stage> {
        self.slots.stage(order)
    }

    /// One pass: configuration, discovery, the watched orders' events and one action of each
    /// rental.
    pub async fn step(
        &mut self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
    ) {
        #[cfg(feature = "test-certificates")]
        {
            self.slots.now = market.now_s();
        }
        self.read_failures(market).await;
        let configured = self.read_configuration(market).await;
        let discovered = if let Ok((orders, after)) = market.orders(self.after.clone()).await {
            self.after = after;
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
                self.work.entry(order.order).or_insert(Work {
                    rental: Rental { order, identity },
                    phase: Phase::Read,
                    after: None,
                    delivered: None,
                    closed: false,
                    released: Vec::new(),
                    checkpoint: None,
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
        let orders: Vec<A64> = self.work.keys().copied().collect();
        let mut read = Vec::new();
        for order in orders {
            if self.read_events(market, &order).await {
                read.push(order);
            } else if self
                .work
                .get(&order)
                .is_some_and(|work| matches!(work.phase, Phase::Read | Phase::Waiting))
            {
                // This order may already occupy a slot that has not been restored.
                admit = false;
            }
        }
        // §1: the rentals recovered from chain and hosting state hold their slots before any
        // order of this pass reserves one.
        let mut advance = Vec::new();
        for order in read {
            let work = &self.work[&order];
            if matches!(work.phase, Phase::Read | Phase::Waiting) {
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
        for order in &advance {
            self.advance(market, hosting, appraiser, order, admit).await;
        }
    }

    /// §1, §5 "Seller configuration retains sandbox.configure", Security Protocol (ServiceInit):
    /// the seller sets its service's configuration with its own wallet; this run reads the
    /// committed `configured` events of that exact service and applies the newest, also while
    /// running. Without one it provisions nothing; disabling stops new slots only. A newest row
    /// that is not a valid configuration leaves no configuration: no older row stands in for it,
    /// and new provisioning stops as a disable does until a valid one is committed.
    async fn read_configuration(&mut self, market: &dyn Market) -> bool {
        let Ok(service) =
            sandbox::service_address(&self.inputs.release, &self.inputs.seller_pubkey)
        else {
            return false;
        };
        let Ok((events, after)) = market.configured(&service, self.configured.clone()).await else {
            return false;
        };
        if let Some(newest) = events.last() {
            match sandbox::configured(newest, &service) {
                Some(config) => {
                    self.config = Some(config);
                    self.slots.configure(config);
                }
                None => {
                    if let Some(config) = self.config.take() {
                        self.slots.configure(SandboxConfigure {
                            enabled: false,
                            ..config
                        });
                    }
                }
            }
        }
        if after.is_some() {
            self.configured = after;
        }
        true
    }

    /// M G11, §5, EP-02: the seller wallet's new `tee.call.failed` rows. They are read before
    /// this pass sends anything, so each concerns an earlier send: a recipient's proven refusal
    /// of a sent configuration, close or release permits its identical resend.
    async fn read_failures(&mut self, market: &dyn Market) {
        let wallet = self.inputs.seller_wallet;
        let (events, after) = match market.call_failures(&wallet, self.failures.clone()).await {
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
            self.failures = after;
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
                Some(sent) if sent.to == failed.to => crate::calls::call_method_id(&sent.method),
                _ => continue,
            };
            let named = |name: &str| method == crate::calls::call_method_id(name);
            let Some(work) = self.work.get_mut(&failed.to) else {
                continue;
            };
            if named("sandbox.rekey") {
                if let Some(committed) = work.committed.as_mut() {
                    committed.refused();
                }
                continue;
            }
            match &mut work.phase {
                Phase::Active { close, .. } if named("sandbox.close") => sent(close),
                Phase::Cleanup { release, .. } if named("sandbox.release_daughter") => {
                    if let Some(release) =
                        release.as_mut().filter(|r| r.nonce == Some(failed.nonce))
                    {
                        release.outcome = Outcome::Refused;
                    }
                }
                // M P19: an invoice is made again only after `not_active`, and after the
                // `bad_cert` of a certificate older than the current registration (X12.2); every
                // other status but `closed` is a defect, which is logged and never sent again.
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
    async fn read_events(&mut self, market: &dyn Market, order: &A64) -> bool {
        let Some(work) = self.work.get_mut(order) else {
            return false;
        };
        if work.phase == Phase::Done {
            return false;
        }
        let Ok((events, after)) = market.order_events(order, work.after.clone()).await else {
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
            if let Some(delivered) = sandbox::lease_delivered(event, order) {
                work.delivered.get_or_insert(delivered);
            } else if sandbox::lease_closed(event, order).is_some() {
                work.closed = true;
            } else if let Some(request) = sandbox::release_requested(event, order) {
                work.released.push(request);
            } else if let Some((generation, binding, session)) =
                sandbox::rekey_binding(event, order)
            {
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
        &mut self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        order: &A64,
        admit: bool,
    ) {
        let Some(work) = self.work.get(order) else {
            return;
        };
        let rental = work.rental.clone();
        match work.phase.clone() {
            Phase::Read | Phase::Waiting => {
                // §2, step 4: the configured price, profile, enable switch and capacity. GOSH
                // Sandbox §5 "Customer BYOP": a missing parent address inventory blocks BYOP.
                let blocked =
                    !admit || rental.order.terms.byop && self.inputs.parent_addresses.is_empty();
                let phase = if blocked || !self.funded(market, &rental.order).await {
                    Phase::Waiting
                } else {
                    match self.slots.consider(&rental.order) {
                        Ok(()) => Phase::Provision,
                        Err(Skip::Duplicate) => Phase::Done,
                        Err(_) => Phase::Waiting,
                    }
                };
                self.set(order, phase);
            }
            Phase::Provision => {
                // §§1, 3: an existing resource of this rental is never created again.
                match hosting.find(&rental).await {
                    Ok(Found::Placed(placed)) => self.set(order, Phase::Placed(*placed)),
                    // §3: an attempt of unknown result is never repeated (also after a restart).
                    Ok(Found::Attempt | Found::Retired) => self.set(order, Phase::Ordered),
                    Ok(Found::None) if admit && self.pending(order) => {
                        // §1: a disable stops a purchase that has not started.
                        if !self.slots.still_admitted(&rental.order) {
                            self.set(order, Phase::Waiting);
                            return;
                        }
                        // §2: the balance again before the spending; without it no slot is held.
                        if !self.funded(market, &rental.order).await {
                            self.slots.release(order);
                            self.set(order, Phase::Waiting);
                            return;
                        }
                        match hosting.provision(&rental).await {
                            Outcome::Refused => {}
                            Outcome::Accepted | Outcome::Unknown => self.set(order, Phase::Ordered),
                        }
                    }
                    _ => {}
                }
            }
            Phase::Ordered => match hosting.find(&rental).await {
                Ok(Found::Placed(placed)) => self.set(order, Phase::Placed(*placed)),
                // Only an undelivered attempt has this disposition (M D5).
                Ok(Found::Retired)
                    if self.pending(order) && hosting.clean(&rental, None).await == Ok(true) =>
                {
                    self.cleaned(order)
                }
                _ => {}
            },
            Phase::Placed(placed) => {
                let Some(placed) = refreshed(hosting, &rental, placed).await else {
                    return;
                };
                match self
                    .exchange(market, hosting, appraiser, &rental, &placed)
                    .await
                {
                    Exchange::Again => {}
                    Exchange::Stalled => self.set(order, Phase::Stalled(placed)),
                    Exchange::Preparing(accepted, buyer_wallet_pubkey, connection) => {
                        self.set(
                            order,
                            Phase::Preparing {
                                placed,
                                accepted,
                                buyer_wallet_pubkey,
                                funded: None,
                            },
                        );
                        self.held().insert(*order, connection);
                    }
                    Exchange::Prepared(prepared) => {
                        let (delivery, evidence, decision) = *prepared;
                        self.set(
                            order,
                            Phase::Delivering {
                                placed,
                                delivery: Box::new(delivery),
                                evidence: Box::new(evidence),
                                decision,
                                sent: None,
                            },
                        )
                    }
                }
            }
            Phase::Preparing {
                placed,
                accepted,
                buyer_wallet_pubkey,
                funded,
            } => {
                if !self.pending(order) {
                    return;
                }
                let release = &self.inputs.release;
                let Ok(wallet) = sbc3::wallet(
                    &release.network,
                    &release.market_package_vector,
                    &buyer_wallet_pubkey,
                ) else {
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
                    let outcome = self.send(market, call).await;
                    self.set(
                        order,
                        Phase::Preparing {
                            placed,
                            accepted,
                            buyer_wallet_pubkey,
                            funded: Some(outcome),
                        },
                    );
                    return;
                }
                // S8.2: the seller verifies the daughter's successful native wallet Init itself
                // before it asks for the final Session.
                let Some(init) = market.buyer_wallet_init(&buyer_wallet_pubkey).await else {
                    if funded == Some(Outcome::Unknown)
                        && self.never_ran(market, &wallet, "receive").await
                    {
                        self.set(
                            order,
                            Phase::Preparing {
                                placed,
                                accepted,
                                buyer_wallet_pubkey,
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
                    Some((buyer_wallet_pubkey, init)),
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
                    && self.never_ran(market, order, "sandbox.invoice").await
                {
                    sent = Some(Outcome::Refused);
                }
                // §3: an accepted or unknown delivery is never sent again; a proven refusal
                // is, while the order is still pending.
                let again = match sent {
                    None => true,
                    Some(outcome) => self.slots.may_retry(order, outcome),
                };
                if again && self.pending(order) {
                    // S4: S2/S3 again immediately before the certificate.
                    let Some(placed) = refreshed(hosting, &rental, placed).await else {
                        return;
                    };
                    if !current_epoch(market, &placed).await {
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
                        let buyer_wallet = session.inference.map(|i| i.buyer_wallet_pubkey);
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
                    // the daughter's exact digest acknowledgement lets the W4 invoice go. A lost
                    // assigning connection cannot hand it off any more.
                    let ack = connection
                        .post(
                            "/v1/sandbox/assign",
                            handoff_request(&delivery, &evidence, &record, &certificate),
                        )
                        .await;
                    let Some(ack) = ack else {
                        return self.set(order, Phase::Stalled(placed));
                    };
                    self.held().insert(*order, connection);
                    if ack != handoff_ack(&evidence.sha256(), &delivery.sha256()) {
                        return;
                    }
                    let call = sandbox::invoice_call(order, &certificate, &delivery.to_canonical());
                    let outcome = self.send(market, call).await;
                    if let Some(work) = self.work.get_mut(order) {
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
                let lost = self.work.get(order).is_none_or(|w| w.lost);
                if placed.is_none() {
                    if let Ok(Found::Placed(found)) = hosting.find(&rental).await {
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
                        let recovered = self.work.get(order).is_some_and(|w| w.committed.is_some());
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
                    && self.never_ran(market, order, "sandbox.close").await
                {
                    close = Some(Outcome::Refused);
                }
                // §5: the delivering seller submits the normal close after the paid end if needed.
                if close.is_none_or(|outcome| outcome == Outcome::Refused)
                    && market.now_s() >= ends_at
                {
                    // An order that cannot pay its own storage rent runs no close. The seller pays
                    // nothing for it: the rental is over at its paid end and nothing waits for
                    // CLOSED. No contract checks that end, so a block of the chain has to show it
                    // and not the guest clock (M P13). The next pass reads an unknown state again.
                    let Ok(Some((balance, rent))) = market.funds(order).await else {
                        return;
                    };
                    let lacks = |at_s| {
                        let owed = rent.owed(at_s + EXTERNAL_EXPIRE_S)?;
                        Some(balance < owed)
                    };
                    let Some(mut unpaid) = lacks(market.now_s()) else {
                        return;
                    };
                    if unpaid {
                        let Ok(chain_s) = market.newest_block_time().await else {
                            return;
                        };
                        if chain_s < ends_at {
                            return;
                        }
                        unpaid = lacks(chain_s) == Some(true);
                    }
                    if unpaid {
                        // M D5: the module deletes the server itself, and only a CLOSED order
                        // takes a release call.
                        match placed.as_ref().map(|p| &p.placement) {
                            None => return,
                            Some(Placement::Module { .. }) => return self.cleaned(order),
                            Some(_) => {}
                        }
                        self.slots.closed(order);
                        return self.set(
                            order,
                            Phase::Cleanup {
                                placed,
                                created: false,
                                release: None,
                            },
                        );
                    }
                    let outcome = self.send(market, sandbox::close_call(order)).await;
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
    async fn recover_slot(&mut self, hosting: &dyn Hosting, order: &A64) -> Result<bool, String> {
        let work = &self.work[order];
        let delivered = work.delivered;
        let closed = work.closed;
        // Sandbox §5: a verified delivery fixes the paid end independently of
        // placement recovery. A hosting failure cannot make this order pending again.
        if let (Some(delivery), false) = (delivered, closed) {
            self.slots.restore(*order, Stage::Active);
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
        let (stage, phase) = match hosting.find(&work.rental).await? {
            // Nothing holds the slot that a call of an earlier run held.
            Found::None if pending => {
                self.slots.release(order);
                return Ok(false);
            }
            Found::None => (Stage::Done, Phase::Done),
            // The order alone waits for that call; its slot is not another order's.
            Found::Unresolved => {
                self.slots.restore(*order, Stage::Provisioning);
                return Ok(true);
            }
            // Also a delivered rental, whose placement the route does not show yet.
            Found::Attempt | Found::Retired if !closed => (Stage::Provisioning, Phase::Ordered),
            Found::Placed(placed) if pending => (Stage::Provisioning, Phase::Placed(*placed)),
            // An attempt can still produce a resource even after the order closes.
            Found::Attempt | Found::Retired => (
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
        if let Some((_, created)) = work.checkpoint {
            self.slots.reserved.insert(*order, created);
        }
        self.slots.restore(*order, stage);
        self.set(order, phase);
        Ok(pending)
    }

    /// §§2, 5: a verified delivery makes the rental active and a verified close stops it.
    fn apply_terminal(&mut self, order: &A64) {
        let Some(work) = self.work.get(order) else {
            return;
        };
        let (delivered, closed) = (work.delivered, work.closed);
        if delivered.is_none() && !closed {
            return;
        }
        let phase = work.phase.clone();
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
                    self.slots.delivered(order);
                    Phase::Active {
                        placed: placed_of(live),
                        ends_at: d.ends_at,
                        close: None,
                    }
                } else {
                    self.slots.closed(order);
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
        &mut self,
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
            None => match hosting.find(rental).await {
                Ok(Found::Placed(placed)) => *placed,
                Ok(Found::None) => return self.cleaned(&order),
                // §3, S8.3: an attempt that can still produce a resource leaves the slot charged
                // until the route confirms its disposal, also when it has no placement.
                Ok(Found::Attempt | Found::Retired) => {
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
            let work = self.work.get(&order);
            let committed = work.is_some_and(|work| work.released.contains(&request));
            if !committed {
                if let Some(original) = release.as_ref().filter(|r| r.outcome != Outcome::Refused) {
                    let unconsumed = match original.status.as_ref() {
                        Some((node, hash)) => market.not_consumed(node, hash).await,
                        None => false,
                    };
                    let unknown = original.outcome == Outcome::Unknown;
                    let method = "sandbox.release_daughter";
                    if !unconsumed && !(unknown && self.never_ran(market, &order, method).await) {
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
                let submission = self.submit(market, call).await;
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
        match hosting.clean(rental, Some(&placed)).await {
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

    fn cleaned(&mut self, order: &A64) {
        self.slots.cleaned(order);
        self.set(order, Phase::Done);
    }

    /// The held assigning connections.
    fn held(&mut self) -> &mut BTreeMap<A64, Box<dyn Connection>> {
        self.connections
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the rental's phase; a held assigning connection ends with `Preparing` and
    /// `Delivering`.
    fn set(&mut self, order: &A64, phase: Phase) {
        if !matches!(phase, Phase::Preparing { .. } | Phase::Delivering { .. }) {
            self.held().remove(order);
        }
        if let Some(work) = self.work.get_mut(order) {
            work.phase = phase;
        }
    }

    /// §2, step 4: "Recheck current PENDING before spending": the order's own verified events
    /// read in this pass show neither delivery nor close.
    fn pending(&self, order: &A64) -> bool {
        self.work
            .get(order)
            .is_some_and(|w| w.delivered.is_none() && !w.closed)
            && self.slots.may_spend(order)
    }

    /// §3, Interfaces §4.2: on one connection, the fresh Boot challenge and its appraisal, the
    /// assignment co-signed by the allocation authority and the measured parent, then the
    /// Session, the retained original evidence and the Delivery the seller checks before signing.
    async fn exchange(
        &mut self,
        market: &dyn Market,
        hosting: &dyn Hosting,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
    ) -> Exchange {
        let order = &rental.order;
        let (network, seller_wallet) = (self.inputs.release.network, self.inputs.seller_wallet);
        let release = self.inputs.manifest.release_id;
        let Some(mut connection) = hosting.connect(&placed.endpoint).await else {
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
            .work
            .get(&order.order)
            .and_then(|w| w.checkpoint)
            .and_then(|(block, _)| appraiser.view(&block))
        else {
            return Exchange::Again;
        };
        let assignment_pubkey = match (&boot.record.key, &placed.lineage) {
            (BootKey::AssignmentPubkey(key), None) => *key,
            (BootKey::MachineIdSha256(_), Some(lineage)) => lineage.ordering_pubkey,
            _ => return Exchange::Again,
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
        let assignment = Assignment {
            network,
            allocation: placed.placement.sha256(),
            boot_sha256: boot.record.sha256(),
            lease: order.order,
            terms_sha256: order.terms_sha256,
            challenge: assign_challenge,
            seller_wallet,
            // Interfaces §2: the parent's addresses for BYOP, empty for other Terms.
            parent_addresses: if order.terms.byop {
                self.inputs.parent_addresses.clone()
            } else {
                Vec::new()
            },
        };
        if !current_epoch(market, placed).await {
            return Exchange::Again;
        }
        let Some(assignment_signature) = hosting.co_sign(placed, &assignment).await else {
            return Exchange::Again;
        };
        let request = sandbox::sign_assignment_request(
            &order.order,
            &AssignmentData {
                allocation: assignment.allocation,
                boot_sha256: assignment.boot_sha256,
                terms_sha256: assignment.terms_sha256,
                challenge: assignment.challenge,
                parent_addresses: assignment.parent_addresses.clone(),
                assignment_pubkey,
                assignment_signature,
            },
        );
        let Some(parent_signature) = market
            .sign(request)
            .await
            .and_then(|r| sandbox::signed_assignment(&r))
        else {
            return Exchange::Again;
        };
        // From here the daughter may have consumed the assignment.
        let submitted = connection
            .post(
                "/v1/sandbox/assign",
                submit_request(&assignment, &parent_signature, &assignment_signature),
            )
            .await;
        if submitted.as_deref() != Some(b"{}") {
            return Exchange::Stalled;
        }
        let accepted = Accepted {
            boot,
            boot_view,
            assignment,
            parent_signature,
            assignment_signature,
            spki,
        };
        if order.terms.inference.is_none() {
            let finished = self
                .finish(
                    appraiser,
                    rental,
                    placed,
                    connection.as_mut(),
                    &accepted,
                    None,
                )
                .await
                .unwrap_or(Exchange::Stalled);
            // X12.2: the evidence handoff goes on the assigning connection.
            if matches!(finished, Exchange::Prepared(_)) {
                self.held().insert(order.order, connection);
            }
            return finished;
        }
        // Security Protocol S8.2: the provisional Session proves only the key preparation; its
        // inference wallet key is the one the seller funds.
        let prepare_challenge = challenge();
        let Some(prepared) = connection
            .post(
                "/v1/sandbox/attest",
                scope_request(order, &seller_wallet, Some((&prepare_challenge, "prepare"))),
            )
            .await
            .and_then(|r| daughter::attest_response::<Session>(&r, &prepare_challenge))
        else {
            return Exchange::Stalled;
        };
        match prepared.record.inference {
            Some(i)
                if self.session_holds(appraiser, placed, &accepted, &prepared)
                    && Some(i.inference_policy_sha256) == order.terms.inference_policy_sha256() =>
            {
                Exchange::Preparing(Box::new(accepted), i.buyer_wallet_pubkey, connection)
            }
            _ => Exchange::Stalled,
        }
    }

    /// §3, Extensions X12.2: `finish` on the held assigning connection. The prepared Delivery is
    /// pending with `sent`, the outcome of the invoice it replaces, if any.
    async fn finish_held(
        &mut self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: Placed,
        accepted: &Accepted,
        buyer_wallet: Option<([u8; 32], Checkpoint)>,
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
            None => {
                self.held().insert(*order, connection);
            }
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
    /// read: then no Session is asked for (S2).
    async fn finish(
        &self,
        appraiser: &dyn Appraiser,
        rental: &Rental,
        placed: &Placed,
        connection: &mut dyn Connection,
        accepted: &Accepted,
        buyer_wallet: Option<([u8; 32], Checkpoint)>,
    ) -> Option<Exchange> {
        let order = &rental.order;
        let seller_wallet = self.inputs.seller_wallet;
        // Extensions X12, Security Protocol S4: the Session view is of the order decision
        // checkpoint the LEASE_DELIVERED Decision names.
        let decision = self.work.get(&order.order)?.checkpoint?;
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
            || session.record.inference.map(|i| i.buyer_wallet_pubkey)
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

    /// §2, step 3: the order's current balance covers its delivery; an unknown one withholds. The
    /// delivery comes at most the lifetime of the hosting call and the provider's hour later.
    async fn funded(&self, market: &dyn Market, order: &VerifiedOrder) -> bool {
        let Ok(Some((balance, storage))) = market.funds(&order.order).await else {
            return false;
        };
        let delivery_s = market.now_s() + EXTERNAL_EXPIRE_S + sandbox::PROVIDER_RESPONSE_S;
        sandbox::funded(order.rent, balance, &storage, delivery_s)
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
            && record.endpoint == placed.endpoint
            && artifacts == Some(record.artifacts)
    }

    /// Security Protocol S2, S4: the exact W4 registration of the seller's proved current
    /// `tee.registration`, and the decision checkpoint of `order` under it: the block of the
    /// order's newest verified event, or the registration's own block when that is later.
    async fn decided_at(&mut self, market: &dyn Market, order: &A64) -> Option<Registered> {
        let wallet = self.inputs.seller_wallet;
        let (registration, block) = market.registration(&wallet).await?;
        let checkpoint = self.work.get_mut(order)?.checkpoint.as_mut()?;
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
        rental: &Rental,
        delivery: &Delivery,
        evidence: &DeliveryEvidence,
        (registration, (block_id, checkpoint_time)): Registered,
    ) -> Option<([u8; sbc3::CERT_LEN], Decision)> {
        let order = &rental.order.order;
        let order_init = OrderInit {
            network: self.inputs.release.network,
            market_package_vector: self.inputs.release.market_package_vector,
            terms: rental.order.terms.clone(),
        };
        let decision = Decision {
            block_id,
            order_init_hash: rental.order.init_hash,
            terms_sha256: rental.order.terms_sha256,
            checkpoint_time,
            // S4: the minimum known applicable exclusive authority cutoff; the registration's
            // expiry is the one this run knows.
            authority_until: sbc3::Registration(registration).expires_at(),
            registration,
        };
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
            seller_pubkey: self.inputs.seller_pubkey,
            digest: delivery.sha256(),
        };
        let response = market
            .sign(sandbox::sign_delivered_request(order, &data))
            .await?;
        let certificate = sandbox::signed_certificate(&response, &expected)?;
        Some((certificate, decision))
    }

    async fn send(&self, market: &dyn Market, call: WalletCall) -> Outcome {
        self.submit(market, call).await.outcome
    }

    /// P19: the last `method` sent to `account` never ran and never will: the seller wallet passed
    /// it over. The proved answer is kept, so the complete read is made once for each call.
    async fn never_ran(&self, market: &dyn Market, account: &A64, method: &str) -> bool {
        let last = {
            let sent = self.sent.lock().unwrap();
            let mut calls = sent.iter().rev();
            let last = calls.find(|(_, s)| s.to == *account && s.method == method);
            last.map(|(nonce, s)| (*nonce, s.from, s.executed))
        };
        let Some((nonce, from, mut executed)) = last else {
            return false;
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
    async fn submit(&self, market: &dyn Market, call: WalletCall) -> Submission {
        let sent = Sent {
            to: call.to,
            method: call.method.clone(),
            from: market.now_s().saturating_sub(EXTERNAL_EXPIRE_S),
            executed: None,
        };
        let submission = market.send(call).await;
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

/// The seller program's Sandbox run: a pass once per block production time, and at once after a
/// pass that took longer (M 3.1).
pub async fn run(
    mut lifecycle: Lifecycle,
    market: &dyn Market,
    hosting: &dyn Hosting,
    appraiser: &dyn Appraiser,
) {
    loop {
        let started = tokio::time::Instant::now();
        appraiser.refresh().await;
        lifecycle.step(market, hosting, appraiser).await;
        tokio::time::sleep_until(started + market.block_production()).await;
    }
}

/// A fresh 32-byte challenge.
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

/// Interfaces §4.2: the assign submission `{assignment,assignment_signature,parent_signature}`.
fn submit_request(assignment: &Assignment, parent: &[u8; 64], co_signer: &[u8; 64]) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    assignment.encode(w.key("assignment"));
    canon::hex(w.key("assignment_signature"), co_signer);
    canon::hex(w.key("parent_signature"), parent);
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
