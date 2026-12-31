//! The trusted daughter supervisor of one lease: `/v1/sandbox/attest`, `/assign` and
//! `/session` (GOSH Sandbox §3, §4; Interfaces §4.2, §4.3).
//!
//! One daughter serves one lease (GOSH Sandbox §3). Its Boot is assigned once; the
//! Session it then attests is fixed. Customer work starts only after the finalized
//! delivery of the order's selected seller names exactly this Session (the daughter
//! independently proves the delivering seller and its own committed Delivery digest before
//! enabling any customer workload, GOSH Sandbox §3), and stops at paid end or verified CLOSED
//! (GOSH Sandbox §5). Access tokens are bound to the TLS connection that proved the
//! Access signature (Interfaces §4.3). A transport replacement keeps the original
//! evidence and appends the natively committed Rekey lineage (Interfaces §4.4,
//! Extensions X12): the supervisor suspends private work, attests the candidate key on
//! evidence-only exchanges, consumes the original parent's RekeyAuthorization once on
//! `/assign`, and serves the successor only after its native commitment. The daughter's own
//! TLS/key/lifecycle owner starts it on a locally observed loss ([`Lease::retire_key`]); the
//! original parent starts a deliberate retirement with a signed RekeyStart on `/assign`.
//!
//! Chain facts come from the verified chain reading through [`Chain`]; an absent or
//! unproved fact is `503 not_ready` (GOSH Sandbox §2 "keep ... non-actionable",
//! Interfaces §4 "503 not_ready when required authority/evidence is absent").

use crate::{
    authority::Authority,
    error::Refusal,
    gateway::{Access as GatewayAccess, ConnectionId, TokenIssued},
    test_buyer::{Gate, TestBuyer},
};
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue},
    response::Response,
    routing::post,
    Router,
};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::future::BoxFuture;
use rand_core::{OsRng, RngCore};
use sandbox_records::{
    canon::{self, Origin, Reader},
    crypto, parent_addresses_sha256, parent_addresses_valid, sbc3, Access, Artifacts, Assignment,
    AttestationOpening, AuthorizeOrder, Boot, BootKey, Checkpoint, CoveredOrder, Decision,
    Delivery, DeliveryEvidence, InferencePolicy, ModuleEvidence, Placement, Profile, Record, Rekey,
    RekeyAuthorization, RekeyEvidence, RekeyOpening, RekeyStart, Scope, Session, SessionInference,
    Terms, A64,
};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};
use tee_miner::Attestor;
use tee_seller::{address, daughter_chain::Lineage, sandbox::Outcome};
use tee_seller_client::lists_end;
use tokio::{sync::watch, task::JoinHandle, time::Instant};

/// A verified funded PENDING order and its exact committed Terms (GOSH Sandbox §2).
#[derive(Clone, Debug)]
pub struct PendingOrder {
    pub payer: A64,
    pub terms: Terms,
    /// The finalized chain time of the proof, seconds.
    pub chain_time_s: u64,
}

/// The current admitted parent registration of a seller wallet (W3/W4).
#[derive(Clone, Debug)]
pub struct Parent {
    pub key: [u8; 32],
    /// SHA-256 of the first 97 bytes of the stamped registration (GOSH Sandbox §4).
    pub identity_sha256: [u8; 32],
}

/// The finalized `lease_delivered` with its linked opening and stamped carrier.
#[derive(Clone, Debug)]
pub struct CommittedDelivery {
    pub delivery: Delivery,
    /// registration[113] || subject[8] || SBC3 certificate[187].
    pub carrier: [u8; sbc3::CARRIER_LEN],
    /// The cutoff C (GOSH Sandbox S3): the committed paid end or an earlier known
    /// retirement, chain seconds.
    pub ends_at: u64,
    /// The finalized chain time of the proof, seconds.
    pub chain_time_s: u64,
}

/// The verified chain reading; `None` means absent or not established.
#[async_trait]
pub trait Chain: Send + Sync {
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder>;
    async fn parent(&self, seller_wallet: &A64) -> Option<Parent>;
    async fn delivery(&self, lease: &A64) -> Option<CommittedDelivery>;
    /// GOSH Sandbox §3, Interfaces §§4.2-4.3: the authenticated module delivery of the
    /// daughter at `placement` for the order `lease` of `seller_wallet`: its original
    /// dedicated ordering-wallet key and its K3 certification, R7 recording and V12 answer.
    /// `None` on the direct route or while unproved.
    async fn module_lineage(
        &self,
        _placement: &Placement,
        _lease: &A64,
        _seller_wallet: &A64,
    ) -> Option<Lineage> {
        None
    }
    /// Extensions X12, T §22 mode 1: the hardware of the module recheck at `at` of the delivery
    /// `lineage` for the replacement Boot `boot_sha256` (`daughter_chain::recheck`); `None`
    /// while unproved.
    async fn module_recheck(
        &self,
        _placement: &Placement,
        _lineage: &Lineage,
        _at: &Checkpoint,
        _boot_sha256: &[u8; 32],
    ) -> Option<[u8; 32]> {
        None
    }
    /// Current native operational authority over the stable, assigned inference wallet.
    async fn buyer_authorized(
        &self,
        _payer: A64,
        _lease: A64,
        _identity: sandbox_records::BuyerWalletIdentity,
    ) -> bool {
        false
    }

    /// The successful VM-generated `avm.account.init` of the canonical K1 inference wallet of
    /// `wallet_id` from its authenticated external deploy (Interfaces §4.3
    /// buyer_wallet_init, Security Protocol S8.2).
    async fn buyer_wallet_init(
        &self,
        _payer: A64,
        _lease: A64,
        _identity: sandbox_records::BuyerWalletIdentity,
        _wallet_id: &[u8; 32],
    ) -> Option<Checkpoint> {
        None
    }
    /// Security Protocol S8.2: the daughter's own signed external Init of the canonical K1
    /// inference wallet of `key`, sent only once the seller funded the wallet's address;
    /// `Refused` when nothing went out.
    async fn init_buyer_wallet(&self, _payer: A64, _nonce: [u8; 32], _key: &SigningKey) -> Outcome {
        Outcome::Refused
    }
    /// Extensions X12: the order's latest committed native `tee.sandbox.rekey` binding, its
    /// generation and H(Rekey); `None` without one.
    async fn rekey_binding(&self, _lease: &A64) -> Option<(u64, [u8; 32])> {
        None
    }
    /// K1, Extensions X7.1: the full address of the canonical inference wallet of
    /// `wallet_id`; `None` when the release does not derive one.
    fn buyer_wallet(&self, _wallet_id: &[u8; 32]) -> Option<A64> {
        None
    }
    /// GOSH Sandbox §5: the test buyer over the initialized inference wallet of `seed` under
    /// `policy`, spending and dispatching only while `gate` is open; `None` when the release runs
    /// none.
    async fn start_test_buyer(
        &self,
        _wallet_id: [u8; 32],
        _seed: &[u8; 32],
        _policy: InferencePolicy,
        _gate: Arc<Gate>,
    ) -> Option<TestBuyer> {
        None
    }
}

/// The public egress of a customer BYOP workload (GOSH Sandbox §5 "Customer BYOP").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Byop {
    /// The parent's addresses, which the workload never reaches: the IPv4 members of the list
    /// that the parent gave with the Assignment and the actual IPv4 peers of its connections.
    pub parent: Vec<Ipv4Addr>,
}

/// The lease workload (the gVisor sandbox with envd).
pub trait Workload: Send + Sync {
    /// Starts the workload of the requested Profile; `byop` is present exactly when the
    /// committed Terms select customer BYOP (GOSH Sandbox §5 "Customer BYOP").
    fn start(&self, requested: &Profile, byop: Option<&Byop>) -> Result<(), String>;
    /// Denies the running BYOP workload another address of the parent.
    fn deny(&self, parent: Ipv4Addr) -> Result<(), String>;
    /// Ends the workload; an error while its termination is not shown.
    fn stop(&self) -> Result<(), String>;
}

struct Assigned {
    connection: Option<ConnectionId>,
    submission: [u8; 32],
    /// GOSH Sandbox §5 "Customer BYOP": the parent's signed public control-plane addresses and its
    /// connections' actual peers, even behind NAT. IPv6 never leaves the lease link.
    parent: Vec<Ipv4Addr>,
    boot: AttestationOpening<Boot>,
    assignment: Assignment,
    parent_signature: [u8; 64],
    assignment_signature: [u8; 64],
    payer: A64,
    terms: Terms,
    session: Session,
    /// The dedicated inference-wallet key generated inside this daughter and the recovery capsule
    /// of its seed, exactly when Terms.inference = true (GOSH Sandbox §5).
    inference: Option<(SigningKey, [u8; sbc3::CAPSULE_LEN])>,
}

/// Interfaces §4.2: the purpose a stage-1 challenge is scoped to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Prepare,
    Delivery,
    Live,
    Rekey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct AssignScope {
    lease: A64,
    terms_sha256: [u8; 32],
    seller_wallet: A64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum StopPhase {
    #[default]
    Serving,
    Stopping,
    Terminal,
}

#[derive(Default, PartialEq, Eq)]
enum WorkloadState {
    #[default]
    Idle,
    Starting,
    Running,
    Stopping,
    RetryStop,
    StopFailed(String),
}

#[derive(Default)]
struct Shared {
    accounting: Option<SigningKey>,
    /// The latest Boot of each open connection.
    boot: HashMap<ConnectionId, AttestationOpening<Boot>>,
    issued: Option<(AssignScope, [u8; 32], AttestationOpening<Boot>)>,
    assigned: Option<Assigned>,
    /// The latest delivery-purpose Session exchange on the assigning connection (Security Protocol
    /// S5): the original of the next pending Delivery.
    parent_session: Option<AttestationOpening<Session>>,
    /// Extensions X12.2: the complete original evidence of each acknowledged pending delivery
    /// handoff by its hash; the committed Delivery names one of them.
    handed: BTreeMap<[u8; 32], DeliveryEvidence>,
    /// The original evidence of the committed Delivery, once its session opened.
    evidence: Option<DeliveryEvidence>,
    /// The verified successful Init of the inference wallet (Interfaces §4.3).
    buyer_wallet_init: Option<Checkpoint>,
    /// The outcome of this daughter's external Init of the inference wallet (S8.2) and the moment
    /// after its send.
    wallet_init: Option<(Outcome, Instant)>,
    /// GOSH Sandbox §5: the test buyer over the initialized inference wallet, once started.
    test_buyer_started: bool,
    pub(crate) test_buyer: Option<Arc<TestBuyer>>,
    /// Whether that start ended, with a buyer or without one, or the lease stopped.
    buyer_settled: watch::Sender<bool>,
    /// The test buyer's committed-lease gate: open from the committed Delivery to the stop, except
    /// in a suspension.
    buyer_gate: Arc<Gate>,
    /// The latest fresh Session exchange of each open connection, and whether its Access is issued.
    live: HashMap<ConnectionId, (AttestationOpening<Session>, bool)>,
    access_challenges: HashMap<ConnectionId, (Scope, [u8; 32])>,
    /// Interfaces §4.4: the one-use RekeyStart challenge of each connection and the
    /// predecessor binding it is scoped to.
    start_challenges: HashMap<ConnectionId, ([u8; 32], [u8; 32])>,
    tokens: HashMap<ConnectionId, [u8; 32]>,
    authority: Option<Arc<Authority>>,
    /// H(Delivery) of the proved delivery, once its session opened.
    delivery_sha256: Option<[u8; 32]>,
    /// The ordered natively committed transport replacements of the live Session
    /// (Interfaces §4.4).
    rekeys: Vec<RekeyOpening>,
    /// Extensions X12: the candidate Boot and Session of a suspended successor exchange.
    candidate: Option<(Boot, Session)>,
    /// The rekey-purpose candidate Session exchange of each open connection.
    rekey_sessions: HashMap<ConnectionId, AttestationOpening<Session>>,
    /// The consumed authorization's opening until its native commitment.
    successor: Option<RekeyOpening>,
    reply_connection: Option<ConnectionId>,
    /// The first connection served with the current key, and with the candidate key of a
    /// suspended successor exchange (`crate::serve::Transport::switch`): every connection
    /// from it on, and none before it, holds that key.
    key_from: u64,
    candidate_from: u64,
    workload: WorkloadState,
    stop: watch::Sender<StopPhase>,
}

impl Shared {
    fn stopped(&self) -> bool {
        *self.stop.borrow() != StopPhase::Serving
    }

    fn serving(&self) -> bool {
        !self.stopped() && self.authority.as_ref().is_none_or(|a| a.current())
    }

    /// The current Boot: the latest replacement's, else the original.
    fn current_boot(&self, original: &Boot) -> Boot {
        self.rekeys
            .last()
            .map_or_else(|| original.clone(), |r| r.evidence.boot.record.clone())
    }

    /// The current Session: the latest replacement's, else the assigned original.
    fn current_session(&self) -> Option<Session> {
        match self.rekeys.last() {
            Some(r) => Some(r.evidence.session.record.clone()),
            None => self.assigned.as_ref().map(|a| a.session.clone()),
        }
    }

    /// The Boot this daughter attests: a suspended successor's candidate, else the current one.
    fn served_boot(&self, original: &Boot) -> Boot {
        self.candidate
            .as_ref()
            .map_or_else(|| self.current_boot(original), |(boot, _)| boot.clone())
    }

    /// The current native binding: H(latest committed Rekey), else H(Delivery).
    fn current_binding(&self) -> Option<[u8; 32]> {
        match self.rekeys.last() {
            Some(r) => Some(r.record.sha256()),
            None => self.delivery_sha256,
        }
    }

    /// Ends every connection's private admission, token and challenge, and the requests admitted
    /// so far, and pauses the test buyer (Security Protocol S5, GOSH Sandbox §5); the lease itself
    /// goes on.
    fn invalidate(&mut self) {
        self.boot.clear();
        self.issued = None;
        self.live.clear();
        self.reply_connection = None;
        self.access_challenges.clear();
        self.start_challenges.clear();
        self.tokens.clear();
        self.authority = self.authority.take().map(|a| a.renew());
        self.buyer_gate.suspend();
    }
}

/// A new TLS key generated inside this daughter: its SPKI digest and the switch that serves it
/// on new connections (`crate::serve::Transport::switch`).
pub type NewKey = (
    [u8; 32],
    Box<dyn FnOnce() -> Result<ConnectionId, String> + Send>,
);

/// The trusted TLS/key owner's source of a new key.
pub type KeySource = Box<dyn Fn() -> Result<NewKey, String> + Send + Sync>;

/// The platform's source of a current verification input.
pub type CollateralSource =
    Box<dyn Fn() -> BoxFuture<'static, Result<Vec<Vec<u8>>, String>> + Send + Sync>;

pub struct Lease {
    boot: Boot,
    observed: Profile,
    artifacts: Artifacts,
    /// The platform's verification input of every opening (Interfaces §4.2).
    collateral: tokio::sync::Mutex<Vec<Vec<u8>>>,
    buyer_read: tokio::sync::Mutex<()>,
    collateral_source: OnceLock<CollateralSource>,
    attestor: Arc<dyn Attestor>,
    chain: Arc<dyn Chain>,
    workload: Arc<dyn Workload>,
    key_source: OnceLock<KeySource>,
    state: Arc<Mutex<Shared>>,
}

type Answer = Result<Vec<u8>, Refusal>;

pub use tee_seller::daughter_tls::MAX_EVIDENCE_BODY;

/// Security Protocol S5 "its control-message limits", Extensions X12.1: T §17 "the request body to
/// the operator API | 64 KiB", for the routes whose requests carry no evidence. `/assign` takes its
/// small requests and the evidence handoff alike.
const MAX_CONTROL_BODY: usize = 64 * 1024;

impl Lease {
    /// `boot` holds the attested host inputs, the TLS key and the endpoint; `artifacts`
    /// the verified selected ProfileEntry (Interfaces §3); `observed` the actual
    /// resources of the daughter; `collateral` the exact verification input of the
    /// platform's evidence, supplied like the miner's own collateral (T §7.1: the
    /// guest checks no certificate). A daughter without it cannot be appraised.
    pub fn new(
        boot: Boot,
        observed: Profile,
        artifacts: Artifacts,
        collateral: Vec<Vec<u8>>,
        attestor: Arc<dyn Attestor>,
        chain: Arc<dyn Chain>,
        workload: Arc<dyn Workload>,
    ) -> Result<Arc<Self>, String> {
        if collateral.is_empty() {
            return Err("no collateral".to_owned());
        }
        // Security Protocol S4: the Delivery's evidence holds the Boot's opening and the Session's,
        // which names more, with this collateral in both.
        let opening = AttestationOpening {
            record: boot,
            challenge: [0; 32],
            evidence: Vec::new(),
            collateral,
        };
        if 2 * opening.to_canonical().len() > MAX_EVIDENCE_BODY {
            return Err("the evidence cannot fit its bound".to_owned());
        }
        let AttestationOpening {
            record: boot,
            collateral,
            ..
        } = opening;
        Ok(Arc::new(Self {
            boot,
            observed,
            artifacts,
            collateral: collateral.into(),
            buyer_read: tokio::sync::Mutex::new(()),
            collateral_source: OnceLock::new(),
            attestor,
            chain,
            workload,
            key_source: OnceLock::new(),
            state: Arc::new(Mutex::new(Shared {
                accounting: Some(SigningKey::generate(&mut OsRng)),
                ..Shared::default()
            })),
        }))
    }

    /// The order this daughter is assigned to, once assigned.
    pub fn assigned_lease(&self) -> Option<A64> {
        self.state().assigned.as_ref().map(|a| a.assignment.lease)
    }

    /// Interfaces §4: `Terms.access_key` of the accepted Assignment.
    pub fn access_key(&self) -> Option<[u8; 32]> {
        self.state().assigned.as_ref().map(|a| a.terms.access_key)
    }

    /// GOSH Sandbox §5: the started test buyer of this lease.
    pub fn test_buyer(&self) -> Option<Arc<TestBuyer>> {
        self.state().test_buyer.clone()
    }

    /// GOSH Sandbox §5, W4: the owner installs the key after the delivery, so a call of the workload
    /// waits for the test buyer; none without inference or after the stop.
    pub(crate) async fn ready_buyer(&self) -> Option<Arc<TestBuyer>> {
        let mut settled = {
            let state = self.state();
            state.assigned.as_ref()?.session.inference?;
            state.buyer_settled.subscribe()
        };
        settled.wait_for(|settled| *settled).await.ok()?;
        self.test_buyer()
    }

    /// Reconcile the live owner slot independently of the immutable Delivery.
    pub async fn refresh_buyer(self: &Arc<Self>) {
        // The chain follower and a fresh session can observe the same owner change.
        let Ok(_read) = self.buyer_read.try_lock() else {
            return;
        };
        let Some((payer, lease, identity)) = ({
            let state = self.state();
            state.assigned.as_ref().and_then(|a| {
                state.delivery_sha256?;
                if state.stopped() {
                    return None;
                }
                Some((
                    a.payer,
                    a.assignment.lease,
                    a.session.inference?.buyer_wallet,
                ))
            })
        }) else {
            return;
        };
        let active = self.chain.buyer_authorized(payer, lease, identity).await;
        let mut state = self.state();
        if !active || !state.serving() || state.candidate.is_some() || state.successor.is_some() {
            state.buyer_gate.suspend();
        } else if state.test_buyer_started {
            state.buyer_gate.resume();
        } else {
            start_test_buyer(self, &mut state);
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/v1/sandbox/attest", post(attest))
            .route("/v1/sandbox/assign", post(assign))
            .route("/v1/sandbox/session", post(session))
            .with_state(self)
    }

    fn state(&self) -> MutexGuard<'_, Shared> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The issued Assignment and its Boot survive a lost submission. Other
    /// challenges, openings and tokens belong only to this connection.
    pub fn connection_closed(&self, connection: ConnectionId) {
        let mut state = self.state();
        state.boot.remove(&connection);
        if let Some(a) = state
            .assigned
            .as_mut()
            .filter(|a| a.connection == Some(connection))
        {
            a.connection = None;
        }
        state.live.remove(&connection);
        state.access_challenges.remove(&connection);
        state.tokens.remove(&connection);
        state.rekey_sessions.remove(&connection);
        if state.reply_connection == Some(connection) {
            state.reply_connection = None;
        }
        state.start_challenges.remove(&connection);
    }

    /// Security Protocol S8.2: once the seller funded the inference wallet's address, this
    /// daughter submits the owner-bound deployment with its independent submitter key; an accepted
    /// or unknown Init is not sent again while its message can run, and later only to a wallet that
    /// is still uninitialized (`NetworkChain::init_wallet`). Nothing is sent after the stop.
    pub async fn init_buyer_wallet(&self) {
        let (key, payer, nonce) = {
            let state = self.state();
            let sent = state.wallet_init.is_some_and(|(outcome, at)| {
                outcome != Outcome::Refused && at.elapsed().as_secs() <= tee_seller::expire_at(0)
            });
            match state.assigned.as_ref().and_then(|a| a.inference.as_ref()) {
                Some((key, _)) if state.serving() && !sent && state.buyer_wallet_init.is_none() => {
                    let assigned = state.assigned.as_ref().expect("assigned inference");
                    (
                        key.clone(),
                        assigned.payer,
                        assigned.assignment.lease[..32]
                            .try_into()
                            .expect("lease dapp"),
                    )
                }
                _ => return,
            }
        };
        let outcome = self.chain.init_buyer_wallet(payer, nonce, &key).await;
        self.state().wallet_init = Some((outcome, Instant::now()));
    }

    /// M 3.1: whether the inference wallet's Init, which this daughter sends, or the commitment of
    /// its replaced transport key is still to be read.
    pub fn waiting_for_effect(&self) -> bool {
        let state = self.state();
        let mut inference = state.assigned.iter().filter_map(|a| a.inference.as_ref());
        state.serving()
            && (state.successor.is_some()
                || state.buyer_wallet_init.is_none() && inference.next().is_some())
    }

    /// A newer chain reading (GOSH Sandbox S3): its chain time and the cutoff it knows.
    /// Neither moves the authority back; reaching the cutoff stops the lease.
    pub fn observe(self: &Arc<Self>, chain_s: u64, cutoff_s: u64) {
        let mut state = self.state();
        if !state.stopped() && state.assigned.is_some() {
            self.track_cutoff(&mut state, chain_s, cutoff_s);
        }
    }

    fn track_cutoff(
        self: &Arc<Self>,
        state: &mut Shared,
        chain_s: u64,
        cutoff_s: u64,
    ) -> Arc<Authority> {
        let now = Instant::now();
        let authority = state.authority.get_or_insert_with(|| {
            let authority = Authority::new(cutoff_s, chain_s, now);
            let (lease, mut watched) = (self.clone(), authority.clone());
            tokio::spawn(async move {
                loop {
                    watched.expire().await;
                    let mut state = lease.state();
                    // This also wakes on verified CLOSED; that stop owns its teardown attempt.
                    if state.stopped() {
                        return;
                    }
                    match &state.authority {
                        // A key replacement ended the watched one, not the lease.
                        Some(next) if !Arc::ptr_eq(next, &watched) => watched = next.clone(),
                        _ => return drop(lease.stop_locked(&mut state)),
                    }
                }
            });
            authority
        });
        authority.anchor(chain_s, now);
        authority.limit(cutoff_s);
        authority.clone()
    }

    /// A verified CLOSED order: stop at once (GOSH Sandbox §5).
    pub async fn closed(&self) {
        self.stop().await;
    }

    /// Security Protocol S6: public transport ends upon entering STOPPING.
    pub async fn stopping(&self) {
        let mut stop = self.state().stop.subscribe();
        let _ = stop.wait_for(|phase| *phase != StopPhase::Serving).await;
    }

    /// Security Protocol S6: guest shutdown follows proved workload teardown.
    pub async fn terminated(&self) {
        let mut stop = self.state().stop.subscribe();
        let _ = stop.wait_for(|phase| *phase == StopPhase::Terminal).await;
    }

    /// Once the listener and its connections have closed, the supervisor owns any remaining
    /// local teardown. A failed retry leaves the lease STOPPING and ends the supervisor with
    /// a machine error so the existing guest init can request poweroff.
    pub(crate) async fn finish_shutdown(&self) -> Result<(), String> {
        let mut stop = self.state().stop.subscribe();
        loop {
            {
                let mut state = self.state();
                if *state.stop.borrow() == StopPhase::Terminal {
                    return Ok(());
                }
                match &state.workload {
                    WorkloadState::RetryStop => drop(self.stop_locked(&mut state)),
                    WorkloadState::StopFailed(error) => {
                        return Err(format!(
                            "broken machine: workload stop failed after retry: {error}"
                        ));
                    }
                    _ => {}
                }
            }
            let _ = stop.changed().await;
        }
    }

    /// Extensions X12, Security Protocol S5: on TLS-key loss, suspected compromise, endpoint
    /// change or key retirement of the live delivered Session, suspends private work at once
    /// (every connection's admission, token and challenge ends) and prepares the candidate Boot
    /// and Session of the new key `tls_spki_sha256` at `endpoint`, which differ from the current
    /// ones only in `tls_spki_sha256`, `endpoint` and `boot_sha256` (Interfaces §4.4). Refused
    /// without established continuity (a stopped lease or no live verified delivery), while
    /// another successor is unresolved, or for the current or a superseded key. On the module
    /// route the successor is accepted only with the proved original-order recheck
    /// ([`Chain::module_recheck`]).
    /// `switch` serves new connections with the candidate key and answers the first of them
    /// (`crate::serve::Transport::switch`); only those connections take part in the successor
    /// exchange, the possession of the candidate key, and after its commitment only they get
    /// private access.
    pub fn begin_rekey(
        &self,
        tls_spki_sha256: [u8; 32],
        endpoint: Origin,
        switch: impl FnOnce() -> Result<ConnectionId, String>,
    ) -> Result<(), &'static str> {
        let mut state = self.state();
        let live = state.authority.as_ref().is_some_and(|a| a.current());
        if state.stopped() || !live || state.delivery_sha256.is_none() {
            return Err("no live verified_delivery session");
        }
        if state.successor.is_some() {
            return Err("another successor is unresolved");
        }
        let superseded = std::iter::once(self.boot.tls_spki_sha256).chain(
            state
                .rekeys
                .iter()
                .map(|r| r.evidence.boot.record.tls_spki_sha256),
        );
        for spki in superseded {
            if spki == tls_spki_sha256 {
                return Err("not a new transport key");
            }
        }
        let mut boot = state.current_boot(&self.boot);
        boot.tls_spki_sha256 = tls_spki_sha256;
        boot.endpoint = endpoint;
        let mut session = state
            .current_session()
            .ok_or("no live verified_delivery session")?;
        let access_key = state.assigned.as_ref().map(|a| a.terms.access_key);
        let sealed = access_key.and_then(|key| sealed(&key, &session.lease, endpoint));
        session.boot_sha256 = boot.sha256();
        session.tls_spki_sha256 = tls_spki_sha256;
        session.endpoint = sealed.ok_or("cannot seal the endpoint")?;
        let first = switch().map_err(|_| "cannot serve the candidate key")?;
        state.invalidate();
        state.rekey_sessions.clear();
        state.candidate = Some((boot, session));
        state.candidate_from = first.0;
        Ok(())
    }

    /// Installs the platform's source of a current verification input once.
    pub fn set_collateral_source(&self, source: CollateralSource) {
        let _ = self.collateral_source.set(source);
    }

    /// Installs the trusted TLS/key owner's source of new keys once.
    pub fn set_key_source(&self, source: KeySource) {
        let _ = self.key_source.set(source);
    }

    /// Security Protocol S5, Interfaces §4.4: TLS-key loss, suspected compromise, endpoint
    /// change or deliberate retirement of the current key, observed by the trusted local
    /// TLS/key/lifecycle owner or triggered by the parent's verified RekeyStart. Private work,
    /// connections, tokens and challenges end at once, without waiting for anyone; then a new
    /// key generated inside this daughter, at its current endpoint, enters the X12 successor
    /// exchange. Without established continuity, or without a new key, the lease stops.
    pub async fn retire_key(&self) -> Result<(), &'static str> {
        {
            let mut state = self.state();
            if state.stopped() {
                return Err("lease stopped");
            }
            state.invalidate();
        }
        let started = match self.key_source.get() {
            Some(source) => match source() {
                Ok((spki, switch)) => {
                    let endpoint = self.state().current_boot(&self.boot).endpoint;
                    self.begin_rekey(spki, endpoint, switch)
                }
                Err(_) => Err("no new transport key"),
            },
            None => Err("no new transport key"),
        };
        if started.is_err() {
            self.stop().await;
        }
        started
    }

    /// Extensions X12: the natively committed `tee.sandbox.rekey` of the consumed successor
    /// `binding_sha256` = H(Rekey) makes it the current binding; fresh verified customer access
    /// may follow. Another binding changes nothing.
    pub fn rekey_committed(&self, binding_sha256: &[u8; 32]) {
        let mut state = self.state();
        if state.stopped()
            || state.successor.as_ref().map(|o| o.record.sha256()) != Some(*binding_sha256)
        {
            return;
        }
        if let Some(opening) = state.successor.take() {
            state.rekeys.push(opening);
        }
        state.candidate = None;
        state.key_from = state.candidate_from;
        state.rekey_sessions.clear();
        state.invalidate();
        // The next native authority reading reopens the buyer gate after rekey.
    }

    /// Extensions X7.1: the measured buyer's authorization of one covered B4 `market.order`:
    /// `order` names this network, lease, Terms and committed Delivery, the canonical inference
    /// wallet of the Session key and the `market.order` method, for a covered inference order
    /// whose delivered session is open, current and not suspended. Signs H(CoveredOrder) with
    /// the original Session accounting key and returns the exact canonical
    /// `sandbox.authorize_order{delivery,order,signature}` body the inference wallet sends to the
    /// Order before its W1 to the Book; `None` otherwise.
    pub fn authorize_order(&self, order: CoveredOrder) -> Option<Vec<u8>> {
        let state = self.state();
        let assigned = state.assigned.as_ref()?;
        let evidence = state.evidence.as_ref()?;
        let live = state.authority.as_ref().is_some_and(|a| a.current());
        let session = &assigned.session;
        let key = session
            .inference
            .map(|i| i.buyer_wallet.wallet_id())
            .filter(|_| assigned.terms.referral_policy.covered)?;
        let delivery = Delivery {
            manifest: session.clone(),
            attestation_challenge: evidence.session.challenge,
            evidence_sha256: evidence.sha256(),
        };
        let a = &assigned.assignment;
        if state.stopped()
            || !live
            || !state.buyer_gate.is_open()
            || state.candidate.is_some()
            || Some(delivery.sha256()) != state.delivery_sha256
            || order.network != a.network
            || order.lease != a.lease
            || order.terms_sha256 != a.terms_sha256
            || Some(order.delivery_sha256) != state.delivery_sha256
            || Some(order.buyer_wallet) != self.chain.buyer_wallet(&key)
            || order.method != tee_market_api::method::MARKET_ORDER
        {
            return None;
        }
        let signature = state.accounting.as_ref()?.sign(&order.sha256()).to_bytes();
        Some(
            AuthorizeOrder {
                delivery,
                order,
                signature,
            }
            .to_canonical(),
        )
    }

    /// Extensions X7.1: the Order address and `sandbox.authorize_order` body of the covered B4
    /// of `purchase`, the CoveredOrder of this network, lease, Terms and committed Delivery;
    /// `None` when [`Lease::authorize_order`] refuses it.
    pub fn cover(&self, purchase: &sandbox_records::Purchase) -> Option<(A64, Vec<u8>)> {
        let order = {
            let state = self.state();
            let a = &state.assigned.as_ref()?.assignment;
            CoveredOrder {
                network: a.network,
                lease: a.lease,
                terms_sha256: a.terms_sha256,
                delivery_sha256: state.delivery_sha256?,
                buyer_wallet: purchase.buyer_wallet,
                nonce: purchase.nonce,
                book: purchase.book,
                method: purchase.method,
                value: purchase.value.clone(),
                fuel_fee_shells: purchase.fuel_fee_shells,
                body_sha256: purchase.body_sha256,
                authorization_id: purchase.authorization_id,
            }
        };
        let lease = order.lease;
        Some((lease, self.authorize_order(order)?))
    }

    /// The order's latest committed rekey binding, read from the chain.
    pub async fn follow_rekey(&self) {
        let Some(lease) = self.assigned_lease() else {
            return;
        };
        if self.state().successor.is_none() {
            return;
        }
        if let Some((_, binding)) = self.chain.rekey_binding(&lease).await {
            self.rekey_committed(&binding);
        }
    }

    async fn stop(&self) {
        let teardown = self.stop_locked(&mut self.state());
        if let Some(teardown) = teardown {
            let _ = teardown.await;
        }
    }

    fn stop_locked(&self, state: &mut Shared) -> Option<JoinHandle<()>> {
        if *state.stop.borrow() == StopPhase::Terminal {
            return None;
        }
        if !state.stopped() {
            if let Some(authority) = &state.authority {
                authority.revoke();
            }
            state.invalidate();
            state.rekey_sessions.clear();
            state.accounting = None;
            // Security Protocol S6: the dedicated inference-wallet seed and its capsule end
            // with the stop.
            if let Some(assigned) = state.assigned.as_mut() {
                assigned.inference = None;
            }
            // GOSH Sandbox §5: no native spend or private dispatch after the stop, and the test
            // buyer's key copy ends with it; a start still running stops when it ends.
            state.buyer_gate.close();
            if let Some(buyer) = state.test_buyer.take() {
                buyer.stop();
            }
            state.buyer_settled.send_replace(true);
            state.stop.send_replace(StopPhase::Stopping);
        }
        let retry = match state.workload {
            WorkloadState::Idle => {
                state.stop.send_replace(StopPhase::Terminal);
                return None;
            }
            WorkloadState::Starting | WorkloadState::Stopping | WorkloadState::StopFailed(_) => {
                return None;
            }
            WorkloadState::Running => false,
            WorkloadState::RetryStop => true,
        };
        state.workload = WorkloadState::Stopping;
        let shared = self.state.clone();
        let workload = self.workload.clone();
        // Own the blocking teardown past cancellation of the HTTP request that asked for it.
        Some(tokio::task::spawn_blocking(move || {
            let stopped = workload.stop();
            let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
            match stopped {
                Ok(()) => {
                    state.workload = WorkloadState::Idle;
                    state.stop.send_replace(StopPhase::Terminal);
                }
                Err(error) => {
                    state.workload = if retry {
                        WorkloadState::StopFailed(error)
                    } else {
                        WorkloadState::RetryStop
                    };
                    // Wake the supervisor while leaving the lease in STOPPING.
                    state.stop.send_modify(|_| {});
                }
            }
        }))
    }

    async fn start_workload(self: &Arc<Self>, profile: Profile, byop: Option<Byop>) -> bool {
        let lease = self.clone();
        // The lease owns startup, even when STOPPING cancels the triggering connection.
        tokio::spawn(async move {
            let starting = lease.clone();
            let started = tokio::task::spawn_blocking(move || {
                if !starting.state().serving() {
                    return Err("workload authority ended".to_owned());
                }
                starting.workload.start(&profile, byop.as_ref())
            })
            .await;
            let started_ok = matches!(&started, Ok(Ok(())));
            let teardown = {
                let mut state = lease.state();
                state.workload = match started {
                    Ok(Err(_)) => WorkloadState::Idle,
                    // A join error does not prove that the workload never started.
                    _ => WorkloadState::Running,
                };
                if state.stopped() {
                    lease.stop_locked(&mut state)
                } else {
                    None
                }
            };
            if let Some(teardown) = teardown {
                let _ = teardown.await;
            }
            started_ok
        })
        .await
        .unwrap_or(false)
    }

    /// The opening of `record` for `challenge`, with fresh evidence.
    async fn opening<T: Record>(
        &self,
        stage: u8,
        challenge: [u8; 32],
        record: T,
    ) -> Result<AttestationOpening<T>, Refusal> {
        if !self.state().serving() {
            return Err(Refusal::NOT_READY);
        }
        let report_data = sbc3::report_data(stage, &challenge, &record.sha256());
        let collateral = self.current_collateral().await;
        let collateral = collateral.map_err(|_| Refusal::NOT_READY)?;
        let evidence = self.attestor.attest(report_data).await;
        let evidence = evidence.map_err(|_| Refusal::NOT_READY)?;
        Ok(AttestationOpening {
            record,
            challenge,
            evidence,
            collateral,
        })
    }

    /// Security Protocol S5: a live opening is judged with current collateral, and a lease may last
    /// longer than the revocation list that the daughter took at its start. From the end of that
    /// list the platform's current one replaces it.
    async fn current_collateral(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut held = self.collateral.lock().await;
        let end = held
            .first()
            .and_then(|collateral| lists_end(&serde_json::from_slice(collateral).ok()?));
        // The bound is never below the chain time by which a verifier judges.
        let bound = |a: &Arc<Authority>| a.bound(Instant::now());
        let now = self.state().authority.as_ref().map(bound);
        let ended = end.zip(now).is_some_and(|(end, now)| now >= end);
        if let Some(source) = self.collateral_source.get().filter(|_| ended) {
            *held = source().await?;
        }
        Ok(held.clone())
    }
}

impl GatewayAccess for Lease {
    fn admit(&self, connection: ConnectionId, token: &[u8; 32]) -> Option<Arc<Authority>> {
        let state = self.state();
        let held = state.tokens.get(&connection)?;
        // Constant-time comparison of the secret token.
        let equal = held.iter().zip(token).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0;
        if !equal || state.stopped() {
            return None;
        }
        state.authority.clone()
    }
}

fn reply(bytes: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// The connection and the exact body, of at most `bound` bytes, of a JSON request without a
/// query.
async fn input(request: Request, bound: usize) -> Result<(ConnectionId, Vec<u8>), Refusal> {
    let connection = *request
        .extensions()
        .get::<ConnectionId>()
        .ok_or(Refusal::NOT_READY)?;
    let json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == "application/json");
    if !json || request.uri().query().is_some() {
        return Err(Refusal::MALFORMED);
    }
    // Extensions X12.1: no transfer coding.
    if request.headers().contains_key(header::TRANSFER_ENCODING) {
        return Err(Refusal::MALFORMED);
    }
    // Security Protocol S4, S5, Extensions X12.1: the complete encoded body is bounded before
    // allocation and while reading.
    let body = to_bytes(request.into_body(), bound)
        .await
        .map_err(|_| Refusal::MALFORMED)?;
    Ok((connection, body.to_vec()))
}

fn answer(result: Answer) -> Response {
    match result {
        Ok(bytes) => reply(bytes),
        Err(refusal) => refusal.response(),
    }
}

fn bad<T>(_: T) -> Refusal {
    Refusal::MALFORMED
}

async fn attest(State(lease): State<Arc<Lease>>, request: Request) -> Response {
    answer(attest_inner(&lease, request).await)
}

/// Interfaces §4.2 `POST /v1/sandbox/attest`.
async fn attest_inner(lease: &Arc<Lease>, request: Request) -> Answer {
    let (connection, body) = input(request, MAX_CONTROL_BODY).await?;
    let mut reader = Reader::new(&body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    let challenge: [u8; 32] = o.key("challenge").and_then(|r| r.hex()).map_err(bad)?;
    let scope = if o.has("lease") {
        let lease_id = o.key("lease").and_then(|r| r.hex()).map_err(bad)?;
        let purpose = match o
            .key("purpose")
            .and_then(|r| r.string())
            .map_err(bad)?
            .as_str()
        {
            "prepare" => Purpose::Prepare,
            "delivery" => Purpose::Delivery,
            "live" => Purpose::Live,
            "rekey" => Purpose::Rekey,
            _ => return Err(Refusal::MALFORMED),
        };
        let seller_wallet = o.key("seller_wallet").and_then(|r| r.hex()).map_err(bad)?;
        o.key("stage")
            .and_then(|r| r.constant("session"))
            .map_err(bad)?;
        let terms_sha256 = o.key("terms_sha256").and_then(|r| r.hex()).map_err(bad)?;
        Some((
            AssignScope {
                lease: lease_id,
                terms_sha256,
                seller_wallet,
            },
            purpose,
        ))
    } else {
        o.key("stage")
            .and_then(|r| r.constant("boot"))
            .map_err(bad)?;
        None
    };
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let Some((scope, purpose)) = scope else {
        // Boot: before assignment, or an inspection of the same original allocation
        // after it, with the current transport key or a suspended successor's candidate
        // key (Interfaces §4.4, Extensions X12).
        let boot = lease.state().served_boot(&lease.boot);
        let opening = lease.opening(sbc3::STAGE_BOOT, challenge, boot).await?;
        let mut state = lease.state();
        if !state.serving() || state.served_boot(&lease.boot) != opening.record {
            return Err(Refusal::NOT_READY);
        }
        // Extensions X12.2: the complete exact canonical AttestationOpening.
        let response = opening.to_canonical();
        state.boot.insert(connection, opening);
        return Ok(response);
    };
    let (session, buyer_key) = {
        let state = lease.state();
        let assigned = state.assigned.as_ref().ok_or(Refusal::NOT_READY)?;
        let a = &assigned.assignment;
        if (a.lease, a.terms_sha256, a.seller_wallet)
            != (scope.lease, scope.terms_sha256, scope.seller_wallet)
        {
            return Err(Refusal::MALFORMED);
        }
        let parent = assigned.connection == Some(connection);
        let buyer_key = assigned
            .session
            .inference
            .map(|i| (assigned.payer, assigned.assignment.lease, i.buyer_wallet));
        let allowed = match purpose {
            // Solely the provisional inference wallet key appraisal before Init, on the
            // assigning connection (Interfaces §4.2, Security Protocol S8.2), while the key
            // exists (S6).
            Purpose::Prepare => {
                parent && assigned.inference.is_some() && state.buyer_wallet_init.is_none()
            }
            Purpose::Delivery => parent && state.rekeys.is_empty(),
            // No private appraisal while a successor exchange is suspended (S5), and only
            // under the current key.
            Purpose::Live => state.candidate.is_none() && connection.0 >= state.key_from,
            // Extensions X12: the suspended successor exchange, under the candidate key.
            Purpose::Rekey => state.candidate.is_some() && connection.0 >= state.candidate_from,
        };
        if !allowed {
            return Err(Refusal::NOT_FOUND);
        }
        if !state.serving() {
            return Err(Refusal::NOT_READY);
        }
        let session = match (purpose, &state.candidate) {
            (Purpose::Rekey, Some((_, candidate))) => candidate.clone(),
            _ => state.current_session().ok_or(Refusal::NOT_READY)?,
        };
        (session, buyer_key)
    };
    // The final Session after the verified Init of the inference wallet (Security Protocol S8.2).
    let buyer_wallet_init = match (purpose, buyer_key) {
        (Purpose::Delivery, Some((payer, order, identity))) => Some(
            lease
                .chain
                .buyer_wallet_init(payer, order, identity, &identity.wallet_id())
                .await
                .ok_or(Refusal::NOT_READY)?,
        ),
        _ => None,
    };
    let opening = lease
        .opening(sbc3::STAGE_SESSION, challenge, session)
        .await?;
    // Extensions X12.2: the complete exact canonical AttestationOpening.
    let response = opening.to_canonical();
    let mut state = lease.state();
    let attested = match (purpose, &state.candidate) {
        (Purpose::Rekey, Some((_, candidate))) => Some(candidate.clone()),
        (Purpose::Rekey, None) => None,
        _ => state.current_session(),
    };
    if !state.serving() || attested.as_ref() != Some(&opening.record) {
        return Err(Refusal::NOT_READY);
    }
    match purpose {
        Purpose::Delivery => {
            if buyer_wallet_init.is_some() {
                state.buyer_wallet_init = buyer_wallet_init;
            }
            state.parent_session = Some(opening);
        }
        Purpose::Live => {
            state.access_challenges.remove(&connection);
            state.live.insert(connection, (opening, false));
        }
        Purpose::Rekey => {
            state.rekey_sessions.insert(connection, opening);
        }
        Purpose::Prepare => {}
    }
    Ok(response)
}

/// GOSH Sandbox §5: starts the test buyer once under the policy and opens its gate. A stop
/// during the start stops the started buyer and drops it with its key copy.
fn start_test_buyer(lease: &Arc<Lease>, state: &mut Shared) {
    let inference = state.assigned.as_ref().and_then(|assigned| {
        let policy = assigned.terms.inference.as_ref()?.inference_policy.clone();
        let covered = assigned.terms.referral_policy.covered;
        Some((
            assigned.session.inference?.buyer_wallet.wallet_id(),
            assigned.inference.as_ref()?.0.to_bytes(),
            policy,
            covered,
        ))
    });
    let Some((wallet_id, seed, policy, covered)) = inference.filter(|_| !state.test_buyer_started)
    else {
        return;
    };
    state.test_buyer_started = true;
    let gate = state.buyer_gate.clone();
    gate.open();
    let lease = lease.clone();
    tokio::spawn(async move {
        let seed = zeroize::Zeroizing::new(seed);
        let buyer = lease
            .chain
            .start_test_buyer(wallet_id, &seed, policy, gate)
            .await;
        drop(seed);
        // Extensions X7.1: a covered order's test buyer sends only covered B4s.
        if let Some(buyer) = buyer.as_ref().filter(|_| covered) {
            let cover: Arc<dyn tee_buyer::Cover> = Arc::new(LeaseCover(Arc::downgrade(&lease)));
            *buyer.buyer.cover.lock().unwrap() = Some(cover);
        }
        let mut state = lease.state();
        match buyer {
            Some(buyer) if state.stopped() => buyer.stop(),
            buyer => state.test_buyer = buyer.map(Arc::new),
        }
        state.buyer_settled.send_replace(true);
    });
}

/// Extensions X7.1: the test buyer's covers, authorized by its lease.
struct LeaseCover(std::sync::Weak<Lease>);

impl tee_buyer::Cover for LeaseCover {
    fn authorize(&self, purchase: &sandbox_records::Purchase) -> Option<([u8; 64], Vec<u8>)> {
        self.0.upgrade()?.cover(purchase)
    }
}

async fn assign(State(lease): State<Arc<Lease>>, request: Request) -> Response {
    answer(assign_inner(&lease, request).await)
}

/// The exact funded pending order whose Terms this daughter can serve, for the one seller they
/// select (GOSH Sandbox §3).
async fn eligible(lease: &Lease, scope: &AssignScope) -> Result<(Terms, A64), Refusal> {
    let order = lease
        .chain
        .pending_order(&scope.lease)
        .await
        .ok_or(Refusal::NOT_READY)?;
    let terms = order.terms;
    if terms.sha256() != scope.terms_sha256
        || terms.seller_wallet != scope.seller_wallet
        || lease.boot.profile != terms.profile
        || !lease.observed.covers(&terms.profile)
    {
        return Err(Refusal::NOT_READY);
    }
    Ok((terms, order.payer))
}

/// Interfaces §4.2 `POST /v1/sandbox/assign`.
async fn assign_inner(lease: &Lease, request: Request) -> Answer {
    if !lease.state().serving() {
        return Err(Refusal::NOT_READY);
    }
    let parent_peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let (connection, body) = input(request, MAX_EVIDENCE_BODY).await?;
    if body.starts_with(b"{\"previous_binding_sha256\":") {
        return start_challenge(lease, connection, &body).await;
    }
    if body.starts_with(b"{\"parent_signature\":") {
        let reply = assign_rekey(lease, connection, &body).await?;
        deny_parent(lease, parent_peer).await;
        return Ok(reply);
    }
    if body.starts_with(b"{\"certificate\":") {
        return assign_delivery(lease, connection, &body).await;
    }
    // Interfaces §4.2: only the exact accepted bytes can resume an interrupted
    // exchange. Keep the original Boot, Session, wallet and pending evidence.
    let submission = crypto::sha256(&body);
    let resumed = {
        let mut state = lease.state();
        if state.assigned.is_some() {
            if state.evidence.is_some() || !state.rekeys.is_empty() || !state.serving() {
                return Err(Refusal::NOT_FOUND);
            }
            let assigned = state.assigned.as_mut().ok_or(Refusal::NOT_FOUND)?;
            if assigned.submission != submission {
                return Err(Refusal::NOT_FOUND);
            }
            assigned.connection = Some(connection);
            true
        } else {
            false
        }
    };
    if resumed {
        deny_parent(lease, parent_peer).await;
        return Ok(b"{}".to_vec());
    }
    let mut reader = Reader::new(&body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    if !o.has("assignment") {
        let scope = AssignScope {
            lease: o.key("lease").and_then(|r| r.hex()).map_err(bad)?,
            seller_wallet: o.key("seller_wallet").and_then(|r| r.hex()).map_err(bad)?,
            terms_sha256: o.key("terms_sha256").and_then(|r| r.hex()).map_err(bad)?,
        };
        o.end().map_err(bad)?;
        reader.finish().map_err(bad)?;
        eligible(lease, &scope).await?;
        let mut state = lease.state();
        if state.assigned.is_some() || !state.serving() {
            return Err(Refusal::NOT_FOUND);
        }
        // A repeat refreshes the Boot evidence without changing what the parent signs.
        let boot = state
            .boot
            .get(&connection)
            .ok_or(Refusal::NOT_READY)?
            .clone();
        let challenge = match &state.issued {
            Some((held, challenge, _)) if *held == scope => *challenge,
            _ => {
                let mut challenge = [0u8; 32];
                OsRng.fill_bytes(&mut challenge);
                challenge
            }
        };
        state.issued = Some((scope, challenge, boot));
        let mut out = Vec::new();
        let mut w = canon::obj(&mut out);
        canon::hex(w.key("challenge"), &challenge);
        w.end();
        return Ok(out);
    }
    let a = Assignment::decode(o.key("assignment").map_err(bad)?).map_err(bad)?;
    let assignment_signature: [u8; 64] = o
        .key("assignment_signature")
        .and_then(|r| r.hex())
        .map_err(bad)?;
    let parent_addresses = o
        .key("parent_addresses")
        .and_then(|r| r.array(Reader::string))
        .map_err(bad)?;
    let parent_signature: [u8; 64] = o
        .key("parent_signature")
        .and_then(|r| r.hex())
        .map_err(bad)?;
    let salt = o.key("salt").and_then(|r| r.hex()).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let scope = AssignScope {
        lease: a.lease,
        terms_sha256: a.terms_sha256,
        seller_wallet: a.seller_wallet,
    };
    let matches_issued =
        |(held, challenge, _): &(AssignScope, [u8; 32], AttestationOpening<Boot>)| {
            *held == scope && *challenge == a.challenge
        };
    if !lease.state().issued.as_ref().is_some_and(matches_issued) {
        return Err(Refusal::MALFORMED);
    }
    if a.network != lease.boot.network
        || a.allocation != lease.boot.placement.sha256()
        || a.boot_sha256 != lease.boot.sha256()
    {
        return Err(Refusal::MALFORMED);
    }
    let digest = a.sha256();
    let parent = lease
        .chain
        .parent(&a.seller_wallet)
        .await
        .ok_or(Refusal::NOT_READY)?;
    if !crypto::verify_strict(&parent.key, &digest, &parent_signature) {
        return Err(Refusal::BAD_SIGNATURE);
    }
    // The path-specific original allocation key (GOSH Sandbox §3).
    let co_signer = match lease.boot.key {
        BootKey::AssignmentPubkey(key) => key,
        BootKey::MachineIdSha256(_) => {
            module_lineage(lease, &a.lease, &a.seller_wallet)
                .await?
                .ordering_signer
        }
    };
    if !crypto::verify_strict(&co_signer, &digest, &assignment_signature) {
        return Err(Refusal::BAD_SIGNATURE);
    }
    // The order is checked again right before the one-use consumption.
    let (terms, payer) = eligible(lease, &scope).await?;
    // Interfaces §2, §4.2: the public parent addresses of the signed hash for BYOP, empty for
    // other Terms; a missing inventory blocks BYOP (GOSH Sandbox §5 "Customer BYOP").
    let public = |ip: &String| tee_seller::select_public_ip(ip.parse().ok()).is_some();
    if parent_addresses_sha256(&parent_addresses, &salt) != a.parent_addresses_sha256
        || !parent_addresses_valid(&parent_addresses)
        || terms.byop == parent_addresses.is_empty()
        || !parent_addresses.iter().all(public)
    {
        return Err(Refusal::MALFORMED);
    }
    // GOSH Sandbox §5: only for inference, the dedicated seed generated inside this daughter and
    // its capsule to the customer's recovery key.
    let inference = match &terms.inference {
        Some(i) => {
            let key = SigningKey::generate(&mut OsRng);
            let capsule = sandbox_client::capsule::seal(
                &i.recovery_key,
                &lease.boot.network,
                &a.lease,
                key.as_bytes(),
            )
            .ok_or(Refusal::MALFORMED)?;
            Some((key, capsule))
        }
        None => None,
    };
    let mut state = lease.state();
    if state.assigned.is_some() || !state.serving() {
        return Err(Refusal::NOT_FOUND);
    }
    let accounting = state.accounting.as_ref().ok_or(Refusal::NOT_READY)?;
    let session = Session {
        network: lease.boot.network,
        lease: a.lease,
        terms_sha256: a.terms_sha256,
        seller_wallet: a.seller_wallet,
        parent_identity_sha256: parent.identity_sha256,
        daughter_release: lease.boot.daughter_release,
        boot_sha256: a.boot_sha256,
        assignment_sha256: digest,
        profile: terms.profile,
        observed_resources: lease.observed,
        artifacts: lease.artifacts,
        accounting_pubkey: accounting.verifying_key().to_bytes(),
        tls_spki_sha256: lease.boot.tls_spki_sha256,
        endpoint: sealed(&terms.access_key, &a.lease, lease.boot.endpoint)
            .ok_or(Refusal::MALFORMED)?,
        inference: inference.as_ref().map(|(key, capsule)| SessionInference {
            buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
                wallet_id: tee_seller::daughter_chain::session_wallet_id(&payer, &a.lease),
                operational_key: key.verifying_key().to_bytes(),
                generation: 1,
            },
            recovery_capsule_sha256: crypto::sha256(capsule),
            inference_policy_sha256: terms.inference_policy_sha256().expect("inference terms"),
        }),
    };
    // Another order may have replaced the challenge during the funding check.
    let (_, _, boot) = state
        .issued
        .take_if(|issued| matches_issued(issued))
        .ok_or(Refusal::MALFORMED)?;
    let signed = parent_addresses.iter().filter_map(|a| a.parse().ok());
    let mut addresses: Vec<Ipv4Addr> = signed.chain(parent_peer).filter_map(ipv4).collect();
    addresses.sort_unstable();
    addresses.dedup();
    state.boot.clear();
    state.assigned = Some(Assigned {
        connection: Some(connection),
        submission,
        parent: addresses,
        boot,
        assignment: a,
        parent_signature,
        assignment_signature,
        payer,
        terms,
        session,
        inference,
    });
    Ok(b"{}".to_vec())
}

/// Extensions X12.2 pending delivery variant of `POST /v1/sandbox/assign`:
/// `{certificate:X187,decision,delivery,evidence}` on the actual assigning connection, before the
/// parent's W4 submission. The evidence opens exactly this daughter's original Boot, Assignment,
/// both signatures and one retained delivery-purpose Session of that connection, and the
/// Delivery commits it; the unstamped certificate is the parent's LEASE_DELIVERED over that
/// Delivery at the Decision's checkpoint time under the Decision's registration, whose key signed
/// the Assignment and whose identity the Session names; the Session view is of the Decision's
/// block and both views name a selected verifier policy; the module checkpoints and the wallet
/// Init are this daughter's own. The complete evidence is retained before the reply
/// `{delivery_sha256,evidence_sha256}`; an identical upload returns the same reply, and none is
/// accepted after the delivery's session opened.
async fn assign_delivery(lease: &Lease, connection: ConnectionId, body: &[u8]) -> Answer {
    let mut reader = Reader::new(body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    let certificate: [u8; sbc3::CERT_LEN] =
        o.key("certificate").and_then(|r| r.hex()).map_err(bad)?;
    let decision = Decision::decode(o.key("decision").map_err(bad)?).map_err(bad)?;
    let delivery = Delivery::decode(o.key("delivery").map_err(bad)?).map_err(bad)?;
    let evidence = DeliveryEvidence::decode(o.key("evidence").map_err(bad)?).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let module = match lease.boot.placement {
        Placement::Vlek { .. } => None,
        Placement::Module { .. } => {
            let (lease_id, seller_wallet) = {
                let state = lease.state();
                let a = &state
                    .assigned
                    .as_ref()
                    .ok_or(Refusal::NOT_FOUND)?
                    .assignment;
                (a.lease, a.seller_wallet)
            };
            let l = module_lineage(lease, &lease_id, &seller_wallet).await?;
            Some(ModuleEvidence {
                certification: l.certification,
                recording: l.recording,
                machine: l.machine,
            })
        }
    };
    let evidence_sha256 = evidence.sha256();
    let delivery_sha256 = delivery.sha256();
    let mut out = Vec::new();
    let mut w = canon::obj(&mut out);
    canon::hex(w.key("delivery_sha256"), &delivery_sha256);
    canon::hex(w.key("evidence_sha256"), &evidence_sha256);
    w.end();
    let mut state = lease.state();
    let assigned = state.assigned.as_ref().ok_or(Refusal::NOT_FOUND)?;
    if assigned.connection != Some(connection) || !state.serving() {
        return Err(Refusal::NOT_FOUND);
    }
    if !state.handed.contains_key(&evidence_sha256) && state.evidence.is_some() {
        return Err(Refusal::NOT_FOUND);
    }
    let session = &assigned.session;
    let registration = sbc3::Registration(decision.registration);
    let parent_key = registration.miner_pubkey();
    let retained = state.handed.contains_key(&evidence_sha256)
        || state.parent_session.as_ref() == Some(&evidence.session);
    let local = delivery.manifest == *session
        && evidence.session.record == *session
        && evidence.session.challenge == delivery.attestation_challenge
        && retained
        && evidence.boot == assigned.boot
        && evidence.assignment == assigned.assignment
        && evidence.module == module
        && evidence.buyer_wallet_init == state.buyer_wallet_init
        && evidence_sha256 == delivery.evidence_sha256
        && decision.terms_sha256 == session.terms_sha256
        && registration.identity_sha256() == session.parent_identity_sha256
        // Extensions X12: both historical appraisal views; the Session's of this decision.
        && evidence.session_view.decision_block == decision.block_id
        && !evidence.boot_view.policies.is_empty()
        && !evidence.session_view.policies.is_empty();
    if !local {
        return Err(Refusal::MALFORMED);
    }
    let certificate = sbc3::Certificate::parse(&certificate).map_err(bad)?;
    let p = &certificate.preimage;
    let certified = evidence.parent_signature == assigned.parent_signature
        && evidence.assignment_signature == assigned.assignment_signature
        && p.kind == sbc3::LEASE_DELIVERED
        && p.digest == delivery_sha256
        && p.issued_at == decision.checkpoint_time
        && p.scope == sbc3::scope(&session.network, &session.lease, &session.seller_wallet)
        && certificate.verify(&parent_key)
        && crypto::verify_strict(
            &parent_key,
            &assigned.assignment.sha256(),
            &assigned.parent_signature,
        );
    if !certified {
        return Err(Refusal::BAD_SIGNATURE);
    }
    state.handed.insert(evidence_sha256, evidence);
    Ok(out)
}

/// Extensions X12.2 rekey variant of `POST /v1/sandbox/assign`:
/// `{parent_signature,rekey_authorization}` on the provisional connection of a suspended
/// successor exchange. The original committed W4 miner key signed H(RekeyAuthorization); the
/// authorization names this network, lease and committed delivery, the current binding and next
/// generation, and exactly the candidate key and the Boot and rekey-purpose Session openings
/// this connection retained. Consumed once into the RekeyEvidence, Rekey and accounting
/// signature, retained until the native commitment; the identical request returns the same
/// `{record,signature}`, any other while it is unresolved refuses.
async fn assign_rekey(lease: &Lease, connection: ConnectionId, body: &[u8]) -> Answer {
    let mut reader = Reader::new(body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    let parent_signature: [u8; 64] = o
        .key("parent_signature")
        .and_then(|r| r.hex())
        .map_err(bad)?;
    if o.has("rekey_start") {
        let start = RekeyStart::decode(o.key("rekey_start").map_err(bad)?).map_err(bad)?;
        o.end().map_err(bad)?;
        reader.finish().map_err(bad)?;
        return rekey_start(lease, connection, start, &parent_signature).await;
    }
    let authorization =
        RekeyAuthorization::decode(o.key("rekey_authorization").map_err(bad)?).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let lease_id = lease.assigned_lease().ok_or(Refusal::NOT_FOUND)?;
    // Extensions X12: on the module route the authorization names the module operator's proved
    // recheck of the original order for exactly the candidate Boot; on the direct route none.
    let rechecked = match (&lease.boot.placement, &authorization.recheck) {
        (Placement::Vlek { .. }, None) => true,
        (Placement::Module { .. }, Some(at)) => {
            let seller_wallet = {
                let state = lease.state();
                let a = state.assigned.as_ref().ok_or(Refusal::NOT_FOUND)?;
                a.assignment.seller_wallet
            };
            let l = module_lineage(lease, &lease_id, &seller_wallet).await?;
            lease
                .chain
                .module_recheck(&lease.boot.placement, &l, at, &authorization.boot_sha256)
                .await
                .is_some()
        }
        _ => false,
    };
    let committed = lease
        .chain
        .delivery(&lease_id)
        .await
        .ok_or(Refusal::NOT_READY)?;
    let registration = sbc3::Registration(
        committed.carrier[..sbc3::REGISTRATION_LEN]
            .try_into()
            .map_err(|_| Refusal::NOT_READY)?,
    );
    let mut state = lease.state();
    if !state.serving() {
        return Err(Refusal::NOT_READY);
    }
    if let Some(done) = &state.successor {
        let same = state.reply_connection == Some(connection)
            && done.evidence.authorization == authorization
            && done.evidence.parent_signature == parent_signature;
        return if same {
            Ok(rekey_reply(done))
        } else {
            Err(Refusal::NOT_READY)
        };
    }
    let (boot, session) = state.candidate.clone().ok_or(Refusal::NOT_FOUND)?;
    // Extensions X12: possession of the candidate key, this connection's.
    if connection.0 < state.candidate_from {
        return Err(Refusal::NOT_FOUND);
    }
    let delivery_sha256 = state.delivery_sha256.ok_or(Refusal::NOT_READY)?;
    if committed.delivery.sha256() != delivery_sha256 {
        return Err(Refusal::NOT_READY);
    }
    let boot_opening = state
        .boot
        .get(&connection)
        .filter(|o| o.record == boot)
        .cloned()
        .ok_or(Refusal::MALFORMED)?;
    let session_opening = state
        .rekey_sessions
        .get(&connection)
        .filter(|o| o.record == session)
        .cloned()
        .ok_or(Refusal::MALFORMED)?;
    let a = &authorization;
    let generation = state.rekeys.len() as u64 + 1;
    if a.network != lease.boot.network
        || a.lease != lease_id
        || a.delivery_sha256 != delivery_sha256
        || Some(a.previous_binding_sha256) != state.current_binding()
        || a.generation != generation
        || a.candidate_spki_sha256 != boot.tls_spki_sha256
        || a.boot_challenge != boot_opening.challenge
        || a.boot_sha256 != boot.sha256()
        || a.session_challenge != session_opening.challenge
        || a.session_sha256 != session.sha256()
        // Extensions X12: both views, as at the delivery.
        || a.boot_view.policies.is_empty()
        || a.session_view.policies.is_empty()
        || !rechecked
    {
        return Err(Refusal::MALFORMED);
    }
    if !crypto::verify_strict(&registration.miner_pubkey(), &a.sha256(), &parent_signature) {
        return Err(Refusal::BAD_SIGNATURE);
    }
    let evidence = RekeyEvidence {
        boot: boot_opening,
        session: session_opening,
        authorization: authorization.clone(),
        parent_signature,
    };
    let record = Rekey {
        network: authorization.network,
        lease: lease_id,
        delivery_sha256,
        previous_binding_sha256: authorization.previous_binding_sha256,
        generation,
        boot_sha256: authorization.boot_sha256,
        session_sha256: authorization.session_sha256,
        evidence_sha256: evidence.sha256(),
    };
    let accounting = state.accounting.as_ref().ok_or(Refusal::NOT_READY)?;
    let opening = RekeyOpening {
        record,
        signature: accounting.sign(&record.sha256()).to_bytes(),
        evidence,
    };
    let reply = rekey_reply(&opening);
    state.reply_connection = Some(connection);
    state.successor = Some(opening);
    Ok(reply)
}

/// Interfaces §2: the address box of `endpoint` in a Session of `lease` for its customer.
fn sealed(access_key: &[u8; 32], lease: &A64, endpoint: Origin) -> Option<[u8; address::LEN]> {
    let at = SocketAddr::new(endpoint.0, endpoint.1);
    address::seal(access_key, address::SESSION, lease, at)
}

fn ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// GOSH Sandbox §5 "Customer BYOP": the authenticated parent came from `peer` after the assignment.
/// The workload is denied a new address of it too, or ends with its lease when it cannot be.
async fn deny_parent(lease: &Lease, peer: Option<IpAddr>) {
    let Some(ip) = peer.and_then(ipv4) else {
        return;
    };
    {
        let mut state = lease.state();
        let running = state.workload != WorkloadState::Idle;
        match &mut state.assigned {
            Some(a) if a.terms.byop && !a.parent.contains(&ip) => a.parent.push(ip),
            _ => return,
        }
        if !running {
            return;
        }
    }
    let workload = lease.workload.clone();
    let denied = tokio::task::spawn_blocking(move || workload.deny(ip)).await;
    if !matches!(denied, Ok(Ok(()))) {
        lease.stop().await;
    }
}

/// The registration of the committed original W4 carrier of the assigned order, and the
/// current binding of the proved ACTIVE delivery with live authority and no unresolved
/// successor; refused otherwise.
async fn current_start(lease: &Lease) -> Result<(sbc3::Registration, [u8; 32]), Refusal> {
    let lease_id = lease.assigned_lease().ok_or(Refusal::NOT_FOUND)?;
    let committed = lease
        .chain
        .delivery(&lease_id)
        .await
        .ok_or(Refusal::NOT_READY)?;
    let registration = sbc3::Registration(
        committed.carrier[..sbc3::REGISTRATION_LEN]
            .try_into()
            .map_err(|_| Refusal::NOT_READY)?,
    );
    let state = lease.state();
    let live = state.authority.as_ref().is_some_and(|a| a.current());
    if state.stopped()
        || !live
        || state.delivery_sha256 != Some(committed.delivery.sha256())
        || state.candidate.is_some()
        || state.successor.is_some()
        || matches!(lease.boot.placement, Placement::Module { .. })
    {
        return Err(Refusal::NOT_READY);
    }
    let binding = state.current_binding().ok_or(Refusal::NOT_READY)?;
    Ok((registration, binding))
}

/// Interfaces §4.4 RekeyStart challenge `{previous_binding_sha256,scope}` on `/assign`: the one-use
/// challenge `{challenge}` of this connection, which holds the current key, for the current
/// binding of the proved ACTIVE delivery.
async fn start_challenge(lease: &Lease, connection: ConnectionId, body: &[u8]) -> Answer {
    let mut reader = Reader::new(body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    let previous: [u8; 32] = o
        .key("previous_binding_sha256")
        .and_then(|r| r.hex())
        .map_err(bad)?;
    let scope = Scope::decode(o.key("scope").map_err(bad)?).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let (_, binding) = current_start(lease).await?;
    let mut state = lease.state();
    if !state.serving() {
        return Err(Refusal::NOT_READY);
    }
    if Some(scope.lease) != state.assigned.as_ref().map(|a| a.assignment.lease)
        || Some(scope.delivery_sha256) != state.delivery_sha256
        || previous != binding
        || connection.0 < state.key_from
    {
        return Err(Refusal::MALFORMED);
    }
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    state
        .start_challenges
        .insert(connection, (previous, challenge));
    let mut out = Vec::new();
    let mut w = canon::obj(&mut out);
    canon::hex(w.key("challenge"), &challenge);
    w.end();
    Ok(out)
}

/// GOSH Sandbox §3, Interfaces §4.2: the proved module delivery of this daughter's own machine
/// and frozen Boot for the order `lease_id` of `seller_wallet`; `503 not_ready` without it.
async fn module_lineage(
    lease: &Lease,
    lease_id: &A64,
    seller_wallet: &A64,
) -> Result<Lineage, Refusal> {
    let BootKey::MachineIdSha256(machine_id_sha256) = lease.boot.key else {
        return Err(Refusal::NOT_READY);
    };
    lease
        .chain
        .module_lineage(&lease.boot.placement, lease_id, seller_wallet)
        .await
        .filter(|l| {
            l.machine_id_sha256 == machine_id_sha256 && l.boot_sha256 == lease.boot.sha256()
        })
        .ok_or(Refusal::NOT_READY)
}

/// Interfaces §4.4 `{parent_signature,rekey_start}` on `/assign`: the RekeyStart of this network,
/// order and current binding, with this connection's outstanding challenge, which it consumes,
/// signed by the original committed W4 parent key, retires the current key
/// ([`Lease::retire_key`]) and answers `{}`.
async fn rekey_start(
    lease: &Lease,
    connection: ConnectionId,
    start: RekeyStart,
    parent_signature: &[u8; 64],
) -> Answer {
    let outstanding = lease.state().start_challenges.remove(&connection);
    let (registration, binding) = current_start(lease).await?;
    if outstanding != Some((binding, start.challenge))
        || start.network != lease.boot.network
        || Some(start.lease) != lease.assigned_lease()
        || start.previous_binding_sha256 != binding
    {
        return Err(Refusal::MALFORMED);
    }
    if !crypto::verify_strict(
        &registration.miner_pubkey(),
        &start.sha256(),
        parent_signature,
    ) {
        return Err(Refusal::BAD_SIGNATURE);
    }
    lease.retire_key().await.map_err(|_| Refusal::NOT_READY)?;
    Ok(b"{}".to_vec())
}

/// Extensions X12.2: exactly `{record:Rekey,signature:Sig}`.
fn rekey_reply(opening: &RekeyOpening) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = canon::obj(&mut out);
    opening.record.encode(w.key("record"));
    canon::hex(w.key("signature"), &opening.signature);
    w.end();
    out
}

async fn session(State(lease): State<Arc<Lease>>, request: Request) -> Response {
    let connection = request.extensions().get::<ConnectionId>().copied();
    let mut response = answer(session_inner(&lease, request).await);
    let state = lease.state();
    let held = connection.filter(|c| state.tokens.contains_key(c));
    if let Some(authority) = held.and(state.authority.clone()) {
        response.extensions_mut().insert(TokenIssued(authority));
    }
    response
}

/// Interfaces §4.3 `POST /v1/sandbox/session`.
async fn session_inner(lease: &Arc<Lease>, request: Request) -> Answer {
    if !lease.state().serving() {
        return Err(Refusal::NOT_READY);
    }
    let (connection, body) = input(request, MAX_CONTROL_BODY).await?;
    if body.starts_with(b"{\"generation\":") {
        return read_opening(lease, connection, &body);
    }
    if !body.starts_with(b"{\"access\":") {
        let scope = Scope::from_canonical(&body).map_err(bad)?;
        return open_session(lease, connection, scope).await;
    }
    let mut reader = Reader::new(&body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    {
        let access = Access::decode(o.key("access").map_err(bad)?).map_err(bad)?;
        let scope = Scope::decode(o.key("scope").map_err(bad)?).map_err(bad)?;
        let signature: [u8; 64] = o.key("signature").and_then(|r| r.hex()).map_err(bad)?;
        o.end().map_err(bad)?;
        reader.finish().map_err(bad)?;
        // A new token/capsule is a fresh private effect, including after the challenge.
        if matches!(&lease.boot.placement, Placement::Module { .. }) {
            let seller = {
                let state = lease.state();
                state
                    .assigned
                    .as_ref()
                    .ok_or(Refusal::NOT_READY)?
                    .assignment
                    .seller_wallet
            };
            module_lineage(lease, &scope.lease, &seller).await?;
        }
        submit_access(lease, connection, access, scope, signature)
    }
}

async fn open_session(lease: &Arc<Lease>, connection: ConnectionId, scope: Scope) -> Answer {
    let (session, live, seller_wallet) = {
        let state = lease.state();
        if state.stopped() {
            return Err(Refusal::NOT_READY);
        }
        let assigned = state.assigned.as_ref().ok_or(Refusal::NOT_READY)?;
        if assigned.assignment.lease != scope.lease {
            return Err(Refusal::NOT_FOUND);
        }
        // Interfaces §4.3: Access is issued once after a fresh Session challenge.
        let Some((live, false)) = state.live.get(&connection).cloned() else {
            return Err(Refusal::NOT_READY);
        };
        (
            assigned.session.clone(),
            live,
            assigned.assignment.seller_wallet,
        )
    };
    if matches!(&lease.boot.placement, Placement::Module { .. }) {
        module_lineage(lease, &scope.lease, &seller_wallet).await?;
    }
    let committed = lease
        .chain
        .delivery(&scope.lease)
        .await
        .ok_or(Refusal::NOT_READY)?;
    let delivery = &committed.delivery;
    let delivery_sha256 = delivery.sha256();
    // A delivery of another Session than this daughter's: it serves nothing.
    if delivery_sha256 != scope.delivery_sha256 || delivery.manifest != session {
        return Err(Refusal::NOT_FOUND);
    }
    // The historical challenge never substitutes for a fresh live one (GOSH Sandbox §5).
    if live.challenge == delivery.attestation_challenge {
        return Err(Refusal::NOT_READY);
    }
    check_carrier(&committed, &delivery_sha256)?;
    let (authority, start, byop) = {
        let mut state = lease.state();
        if state.stopped() {
            return Err(Refusal::NOT_READY);
        }
        let assigned = state.assigned.as_ref().ok_or(Refusal::NOT_READY)?;
        let byop = assigned.terms.byop.then(|| Byop {
            parent: assigned.parent.clone(),
        });
        // Extensions X12.2: the committed Delivery names an acknowledged original handoff.
        let evidence = state
            .handed
            .get(&delivery.evidence_sha256)
            .cloned()
            .ok_or(Refusal::NOT_READY)?;
        state.evidence = Some(evidence);
        state.delivery_sha256 = Some(delivery_sha256);
        let authority = lease.track_cutoff(&mut state, committed.chain_time_s, committed.ends_at);
        if !authority.current() {
            return Err(Refusal::NOT_READY);
        }
        let start = state.workload == WorkloadState::Idle;
        if start {
            state.workload = WorkloadState::Starting;
        }
        (authority, start, byop)
    };
    if start && !lease.start_workload(session.profile, byop).await {
        // A local launch failure stops nothing paid: the next request starts the workload
        // again, and one that keeps failing is a machine error.
        return Err(Refusal::NOT_READY);
    }
    if !authority.current() {
        return Err(Refusal::NOT_READY);
    }
    // Wallet reads must not stall Access, the capsule or ordinary commands.
    if session.inference.is_some() {
        let running = lease.clone();
        tokio::spawn(async move { running.refresh_buyer().await });
    }
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    let (access, generation, binding) = {
        let mut state = lease.state();
        // The live opening is of the current binding (a replacement clears it).
        let current = state.current_session().ok_or(Refusal::NOT_READY)?;
        if !matches!(state.live.get(&connection), Some((l, false)) if *l == live) {
            return Err(Refusal::NOT_READY);
        }
        if state.access_challenges.contains_key(&connection) {
            return Err(Refusal::NOT_READY);
        }
        let access = Access {
            network: session.network,
            lease: scope.lease,
            request_sha256: scope.sha256(),
            tls_spki_sha256: current.tls_spki_sha256,
            challenge,
        };
        state
            .access_challenges
            .insert(connection, (scope, challenge));
        let binding = state.current_binding().ok_or(Refusal::NOT_READY)?;
        (access, state.rekeys.len() as u64, binding)
    };
    // Extensions X12.1: the digests of the immutable evidence objects, read separately.
    let mut out = Vec::new();
    let mut w = canon::obj(&mut out);
    access.encode(w.key("access"));
    canon::hex(w.key("certificate"), &committed.carrier);
    canon::hex(w.key("current_binding_sha256"), &binding);
    canon::dec(w.key("current_generation"), generation);
    delivery.encode(w.key("delivery"));
    canon::hex(w.key("evidence_sha256"), &delivery.evidence_sha256);
    canon::hex(w.key("live_sha256"), &live.sha256());
    w.end();
    Ok(out)
}

/// Extensions X12.1 read `{generation,opening,scope}` on a connection with a fresh live
/// opening of the open delivered session: the exact canonical DeliveryEvidence (`delivery`,
/// generation 0), the live AttestationOpening(Session) (`live`, the current generation) or the
/// RekeyOpening of generation 1..current (`rekey`).
fn read_opening(lease: &Lease, connection: ConnectionId, body: &[u8]) -> Answer {
    let mut reader = Reader::new(body).map_err(bad)?;
    let mut o = reader.obj().map_err(bad)?;
    let generation = o.key("generation").and_then(|r| r.u64()).map_err(bad)?;
    let opening = o.key("opening").and_then(|r| r.string()).map_err(bad)?;
    let scope = Scope::decode(o.key("scope").map_err(bad)?).map_err(bad)?;
    o.end().map_err(bad)?;
    reader.finish().map_err(bad)?;
    let state = lease.state();
    let (live, _) = state.live.get(&connection).ok_or(Refusal::NOT_READY)?;
    let evidence = state.evidence.as_ref().ok_or(Refusal::NOT_READY)?;
    if !state.serving()
        || state.delivery_sha256 != Some(scope.delivery_sha256)
        || state.assigned.as_ref().map(|a| a.assignment.lease) != Some(scope.lease)
    {
        return Err(Refusal::NOT_FOUND);
    }
    let current = state.rekeys.len() as u64;
    match (opening.as_str(), generation) {
        ("delivery", 0) => Ok(evidence.to_canonical()),
        ("live", g) if g == current => Ok(live.to_canonical()),
        ("rekey", g) if (1..=current).contains(&g) => {
            Ok(state.rekeys[(g - 1) as usize].to_canonical())
        }
        _ => Err(Refusal::NOT_FOUND),
    }
}

/// The stamped carrier certifies exactly this Delivery under the parent's stamped key
/// (GOSH Sandbox §4 SBC3).
fn check_carrier(committed: &CommittedDelivery, delivery_sha256: &[u8; 32]) -> Result<(), Refusal> {
    let carrier = &committed.carrier;
    let registration = sbc3::Registration(
        carrier[..sbc3::REGISTRATION_LEN]
            .try_into()
            .map_err(|_| Refusal::NOT_READY)?,
    );
    let certificate = sbc3::Certificate::parse(&carrier[sbc3::REGISTRATION_LEN + 8..])
        .map_err(|_| Refusal::NOT_READY)?;
    let session = &committed.delivery.manifest;
    let ok = carrier[sbc3::REGISTRATION_LEN..sbc3::REGISTRATION_LEN + 8] == [0; 8]
        && certificate.preimage.kind == sbc3::LEASE_DELIVERED
        && certificate.preimage.digest == *delivery_sha256
        && certificate.preimage.scope
            == sbc3::scope(&session.network, &session.lease, &session.seller_wallet)
        && certificate.verify(&registration.miner_pubkey());
    if ok {
        Ok(())
    } else {
        Err(Refusal::NOT_READY)
    }
}

fn submit_access(
    lease: &Lease,
    connection: ConnectionId,
    access: Access,
    scope: Scope,
    signature: [u8; 64],
) -> Answer {
    let mut state = lease.state();
    let (expected_scope, challenge) = *state
        .access_challenges
        .get(&connection)
        .ok_or(Refusal::MALFORMED)?;
    let current = state.current_session().ok_or(Refusal::NOT_READY)?;
    let assigned = state.assigned.as_ref().ok_or(Refusal::NOT_READY)?;
    let expected = Access {
        network: current.network,
        lease: expected_scope.lease,
        request_sha256: expected_scope.sha256(),
        tls_spki_sha256: current.tls_spki_sha256,
        challenge,
    };
    if scope != expected_scope || access != expected {
        return Err(Refusal::MALFORMED);
    }
    let authority = state.authority.clone().ok_or(Refusal::NOT_READY)?;
    if state.stopped() || !authority.current() || state.candidate.is_some() {
        return Err(Refusal::NOT_READY);
    }
    if !crypto::verify_strict(&assigned.terms.access_key, &access.sha256(), &signature) {
        return Err(Refusal::BAD_SIGNATURE);
    }
    let capsule = assigned.inference.as_ref().map(|(_, capsule)| *capsule);
    state.access_challenges.remove(&connection);
    if let Some((_, issued)) = state.live.get_mut(&connection) {
        *issued = true;
    }
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    state.tokens.insert(connection, token);
    let mut out = Vec::new();
    let mut w = canon::obj(&mut out);
    canon::hex(w.key("access_token"), &token);
    // Interfaces §4.3: the capsule after the verified delivery and Access, exactly on inference.
    if let Some(capsule) = &capsule {
        canon::hex(w.key("recovery_capsule"), capsule);
    }
    w.end();
    Ok(out)
}
