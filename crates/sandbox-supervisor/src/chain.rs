//! The daughter's verified chain reading over proven events (GOSH Sandbox §§2-5,
//! Interfaces §§4.2-4.3; `TEE_Market.md` 3.1).
//!
//! Every fact comes from an event proven with the AVM's own code together with the
//! inbound message of its transaction (`tee_event_proof::prove_event_message`): the
//! order's verified funded created event and Terms, its `lease_delivered` with the
//! linked W4 `stream.invoice` carrier, its `lease_closed`, and the seller wallet's
//! newest W3 `tee.registration`. A fact that is absent or does not verify is `None`
//! (`503 not_ready`).

use crate::{
    lease::{Chain, CommittedDelivery, Lease, Parent, PendingOrder},
    test_buyer::{self, BuyerInputs, Gate, TestBuyer},
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_client::lifecycle::{self, observe_lease, Lifecycle};
use sandbox_records::{sbc3, Checkpoint, InferencePolicy, NetworkRelease, Placement, A64};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_event_proof::{Event, Inbound};
use tee_seller::{
    daughter_chain::{
        admission, code_store, extends_known, module_lineage, nitro_epoch, rechecked_at_epoch,
        recorded_since, selection, verifier, Lineage, ModuleChain, ACCOUNT_INIT, CODE_SELECTED,
        DAUGHTER_RECHECKED, DEPLOY_RESULT,
    },
    policy_opening::policy_opening,
    sandbox::{Outcome, VerifiedOrder},
};

/// `TEE_Market.md` G12: the event of the stored W3 registration.
pub const REGISTRATION: &str = "tee.registration";

/// Proven events of one account, and the daughter's one native send.
#[async_trait]
pub trait Events: Send + Sync {
    /// The events of `account`, of `name` if given, each proven with its inbound message.
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String>;
    /// V12, X12: the answers of the Nitro verifier contract `nitro` to the orders of `wallet` since
    /// `from` (`daughter_chain::recorded_since`): its `deploy.result` and, of any order, its
    /// `deploy.daughter.rechecked`.
    async fn answers(
        &self,
        nitro: &A64,
        _wallet: &A64,
        from: u64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        let mut rows = self.events(nitro, Some(DEPLOY_RESULT)).await?;
        rows.extend(self.events(nitro, Some(DAUGHTER_RECHECKED)).await?);
        rows.retain(|(event, _)| event.time >= from);
        Ok(rows)
    }
    /// The time of the newest block, sampled before a reading's events (3.1), seconds.
    async fn newest_block_time(&self) -> Result<u64, String>;
    /// Security Protocol S8.2: the external Init of the K1 wallet of the key `seed`
    /// (`NetworkChain::init_wallet`); a reading without a native sender sends nothing.
    async fn init_wallet(&self, _seed: &[u8; 32]) -> Result<(), tee_seller::SendError> {
        Err(tee_seller::SendError::Refused("no native sender".into()))
    }
}

#[async_trait]
impl Events for tee_seller::network::NetworkChain {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self.proved_events(account, name, None).await?.0)
    }
    async fn answers(
        &self,
        nitro: &A64,
        wallet: &A64,
        from: u64,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        self.module_answers(nitro, wallet, from).await
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        tee_seller::network::NetworkChain::newest_block_time(self).await
    }
    async fn init_wallet(&self, seed: &[u8; 32]) -> Result<(), tee_seller::SendError> {
        tee_seller::network::NetworkChain::init_wallet(self, seed).await
    }
}

/// Scoped tests read the local stand's native event frames and linked executions.
#[cfg(feature = "test-stand")]
#[async_trait]
impl Events for tee_seller::stand::StandProofs {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self.proved(Some(account), name, None).await?.0)
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        tee_seller::stand::StandProofs::newest_block_time(self).await
    }
}

/// `TEE_Market.md` G12: platform u8 1 TDX, 2 SNP.
fn platform(name: &[u8]) -> Option<u8> {
    match name {
        b"tdx" => Some(1),
        b"snp" => Some(2),
        _ => None,
    }
}

fn hex_bytes<const N: usize>(value: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(value, &mut out).ok()?;
    (hex::encode(out) == value).then_some(out)
}

/// `TEE_Market.md` W3: the stored registration of `wallet` as its `tee.registration`
/// event carries it, in the 113 bytes that W4 stamps (G12).
pub fn registration(event: &Event, wallet: &A64) -> Option<sbc3::Registration> {
    let fields = [
        ("expires_at", "u64"),
        ("issued_at", "u64"),
        ("miner_pubkey", "data"),
        ("platform", "data"),
        ("release_id", "data"),
        ("tls_spki_sha256", "data"),
        ("wallet_pubkey", "data"),
    ];
    let source = [&event.src_dapp_id[..], &event.src_account[..]].concat();
    if event.event_name != REGISTRATION
        || source != hex::encode(wallet)
        || event.topics != [hex::encode(wallet)]
        || event.fields.len() != fields.len()
    {
        return None;
    }
    let values: Vec<&str> = event
        .fields
        .iter()
        .zip(fields)
        .map(|(field, (name, kind))| {
            (field.name == name && field.kind == kind)
                .then_some(field.value.as_deref())
                .flatten()
        })
        .collect::<Option<_>>()?;
    let expires_at: u64 = values[0].parse().ok()?;
    let issued_at: u64 = values[1].parse().ok()?;
    let mut r = [0u8; sbc3::REGISTRATION_LEN];
    r[..32].copy_from_slice(&hex_bytes::<32>(values[2])?);
    r[32..64].copy_from_slice(&hex_bytes::<32>(values[5])?);
    r[64] = platform(&hex::decode(values[3]).ok()?)?;
    r[65..97].copy_from_slice(&hex_bytes::<32>(values[4])?);
    r[97..105].copy_from_slice(&issued_at.to_le_bytes());
    r[105..].copy_from_slice(&expires_at.to_le_bytes());
    Some(sbc3::Registration(r))
}

/// Extensions X12: the order's native rekey event and its generation and binding, as the
/// seller program reads them.
pub use tee_seller::sandbox::{rekey, REKEY};

type AuthorityViews = Mutex<BTreeMap<(A64, Option<&'static str>), Vec<(Event, Inbound)>>>;

/// The production [`Chain`] of a daughter.
pub struct ProvedChain<E> {
    release: NetworkRelease,
    /// The K3 release id of this daughter.
    daughter_release: [u8; 32],
    events: E,
    /// GOSH Sandbox §5: the network inputs of the daughter's test buyer, if it runs one.
    buyer: Option<BuyerInputs>,
    /// K4, T §15: the daughter's platform and the code hash of the image's `verifier.wasm`, the
    /// exact executable of that platform's verifier from the approved release, when it holds the
    /// opening of that platform.
    verifier: Option<(&'static str, [u8; 32])>,
    nitro_verifier_wasms: Vec<Vec<u8>>,
    authority_views: AuthorityViews,
    newest_time: AtomicU64,
}

impl<E: Events> ProvedChain<E> {
    pub fn new(release: NetworkRelease, daughter_release: [u8; 32], events: E) -> Self {
        Self {
            release,
            daughter_release,
            events,
            buyer: None,
            verifier: None,
            nitro_verifier_wasms: Vec::new(),
            authority_views: Mutex::default(),
            newest_time: AtomicU64::default(),
        }
    }

    /// K4, T §15: the image's `verifier.wasm` of the daughter's `platform`; without it, or
    /// without its opening for that platform, no selection opens. It is opened once here.
    pub fn with_verifier(mut self, platform: &'static str, wasm: Option<Vec<u8>>) -> Self {
        self.verifier = wasm.and_then(|wasm| {
            let code_hash = sandbox_records::crypto::blake3(&wasm);
            let opening = policy_opening(&wasm, &code_hash)?;
            (opening.scope.split(':').next() == Some(platform)).then_some((platform, code_hash))
        });
        self
    }

    pub fn with_nitro_verifiers(mut self, wasms: Vec<Vec<u8>>) -> Self {
        self.nitro_verifier_wasms = wasms;
        self
    }

    async fn current_nitro_epoch(&self) -> Option<u64> {
        let now = self.events.newest_block_time().await.ok()?;
        self.newest_time.fetch_max(now, Ordering::SeqCst);
        let verifier = verifier(&self.release, "nitro")?;
        let mut rows = self.current_events(&verifier, Some(ACCOUNT_INIT)).await?;
        rows.extend(self.current_events(&verifier, Some(CODE_SELECTED)).await?);
        if now < self.newest_time.load(Ordering::SeqCst) {
            return None;
        }
        nitro_epoch(
            &self.release,
            &rows,
            self.nitro_verifier_wasms.iter().map(Vec::as_slice),
            now,
        )
    }

    /// S3: each decision reads the complete relevant scope and must retain
    /// the authenticated rows already seen in that scope. A failed or regressing
    /// read must not renew authority or forget the high-water observation.
    async fn current_events(
        &self,
        account: &A64,
        name: Option<&'static str>,
    ) -> Option<Vec<(Event, Inbound)>> {
        let rows = self.events.events(account, name).await.ok()?;
        self.retained((*account, name), rows)
    }

    /// The module's answers to the orders of `wallet` since `from`, retained as `current_events`
    /// does.
    async fn current_answers(&self, wallet: &A64, from: u64) -> Option<Vec<(Event, Inbound)>> {
        let nitro = verifier(&self.release, "nitro")?;
        let rows = self.events.answers(&nitro, wallet, from).await.ok()?;
        self.retained((*wallet, Some(DEPLOY_RESULT)), rows)
    }

    fn retained(
        &self,
        scope: (A64, Option<&'static str>),
        rows: Vec<(Event, Inbound)>,
    ) -> Option<Vec<(Event, Inbound)>> {
        let mut held = self
            .authority_views
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let known = held.entry(scope).or_default();
        if !extends_known(known, &rows) {
            return None;
        }
        *known = rows;
        Some(known.clone())
    }

    /// GOSH Sandbox S3, M K4: the current selection of the daughter's platform verifier opens
    /// with the image's executable for that platform. Otherwise new sensitive operations are
    /// refused; the cutoff C does not depend on it.
    async fn current_selection_opens(&self) -> bool {
        let Some((platform, opened)) = self.verifier else {
            return false;
        };
        let Some(verifier) = verifier(&self.release, platform) else {
            return false;
        };
        // X12: read the complete named selection scope, and only fall back to
        // Init if no selection has ever been observed. S3: current_events
        // rejects an omitted previously proved selection, even an empty replay.
        let Some(mut rows) = self.current_events(&verifier, Some(CODE_SELECTED)).await else {
            return false;
        };
        if rows.is_empty() {
            let Some(init) = self.current_events(&verifier, Some(ACCOUNT_INIT)).await else {
                return false;
            };
            // A concurrent decision may have observed a selection while Init
            // was being read. Do not authorize the superseded Init in that case.
            let views = self
                .authority_views
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if views
                .get(&(verifier, Some(CODE_SELECTED)))
                .is_some_and(|known| !known.is_empty())
            {
                return false;
            }
            rows = init;
        }
        selection(&verifier, &rows).is_some_and(|current| current.2 == opened)
    }

    /// GOSH Sandbox §5: the daughter runs its test buyer with these network inputs.
    pub fn with_buyer(mut self, buyer: BuyerInputs) -> Self {
        self.buyer = Some(buyer);
        self
    }

    /// The order at `lease` and its lifecycle, with the chain time of the reading: the
    /// newest block sampled before its events (GOSH Sandbox S3, M P13). No chain time,
    /// no reading.
    pub async fn lifecycle(&self, lease: &A64) -> Option<(VerifiedOrder, Lifecycle, u64)> {
        let now = self.events.newest_block_time().await.ok()?;
        self.newest_time.fetch_max(now, Ordering::SeqCst);
        let events = self.current_events(lease, None).await?;
        let (order, state) = observe_lease(&self.release, lease, &events).ok()??;
        // Still accept an authenticated terminal close; an older time cannot
        // authorize new work or renew an existing cutoff.
        if now < self.newest_time.load(Ordering::SeqCst)
            && !matches!(&state, Lifecycle::Closed { .. })
        {
            return None;
        }
        Some((order, state, now))
    }

    /// GOSH Sandbox S3: the cutoff C of the daughter's work, the committed paid end or
    /// the daughter release's earlier K3 `retire_at`; `None` while the K3 admission of
    /// the release is unknown.
    async fn cutoff(&self, paid_end: u64) -> Option<u64> {
        let k3 = code_store(&self.release)?;
        let events = self.current_events(&k3, None).await?;
        let admission = admission(&k3, &self.daughter_release, &events)?;
        Some(admission.retire_at.map_or(paid_end, |at| at.min(paid_end)))
    }

    /// GOSH Sandbox S3, §5: one reading per `period`, the network's block production
    /// time (3.1), advances the lease's chain time and lowers its cutoff to a known
    /// retirement; a verified CLOSED stops the lease. An unknown view neither extends
    /// nor ends the existing cutoff. Before that, the inference wallet's Init once its
    /// address is funded (Security Protocol S8.2).
    pub async fn follow(&self, lease: Arc<Lease>, period: Duration) {
        loop {
            tokio::time::sleep(period).await;
            let Some(id) = lease.assigned_lease() else {
                continue;
            };
            lease.init_buyer_wallet().await;
            lease.follow_rekey().await;
            match self.lifecycle(&id).await {
                Some((_, Lifecycle::Closed { .. }, _)) => {
                    lease.closed().await;
                    return;
                }
                Some((_, Lifecycle::Active(w), now)) => {
                    let paid_end = w.delivered.ends_at;
                    let cutoff = self.cutoff(paid_end).await.unwrap_or(paid_end);
                    lease.observe(now, cutoff);
                }
                _ => {}
            }
        }
    }
}

#[async_trait]
impl<E: Events> Chain for ProvedChain<E> {
    async fn start_test_buyer(
        &self,
        seed: &[u8; 32],
        policy: InferencePolicy,
        gate: Arc<Gate>,
    ) -> Option<TestBuyer> {
        Some(test_buyer::start(self.buyer.as_ref()?, seed, policy, gate).await)
    }
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        if !self.current_selection_opens().await {
            return None;
        }
        match self.lifecycle(lease).await? {
            (order, Lifecycle::Pending, chain_time_s) => Some(PendingOrder {
                terms: order.terms,
                chain_time_s,
            }),
            _ => None,
        }
    }

    async fn parent(&self, seller_wallet: &A64) -> Option<Parent> {
        let now = self.events.newest_block_time().await.ok()?;
        if now < self.newest_time.fetch_max(now, Ordering::SeqCst) {
            return None;
        }
        let events = self
            .current_events(seller_wallet, Some(REGISTRATION))
            .await?;
        // One wallet holds at most one registration, the newest (W3).
        let registration = registration(&events.last()?.0, seller_wallet)?;
        if now < self.newest_time.load(Ordering::SeqCst) || registration.expires_at() <= now {
            return None;
        }
        Some(Parent {
            key: registration.miner_pubkey(),
            identity_sha256: registration.identity_sha256(),
        })
    }

    /// GOSH Sandbox §3, Interfaces §4.3: the module delivery from the proved R2 order and R7
    /// recording of the module operator's order contract, the K3 certification and the
    /// answer that the Nitro verifier accepted, as the parent reads it.
    async fn module_lineage(
        &self,
        placement: &Placement,
        lease: &A64,
        seller_wallet: &A64,
    ) -> Option<Lineage> {
        let Placement::Module {
            module_operator,
            order,
            ordering_wallet,
            ..
        } = placement
        else {
            return None;
        };
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let oc = sbc3::operator_order(network, vector, module_operator).ok()?;
        let k3 = code_store(&self.release)?;
        let code_store = self.current_events(&k3, None).await?;
        let order_contract = self.current_events(&oc, None).await?;
        let from = recorded_since(&oc, *order, &order_contract)?;
        let nitro = self.current_answers(ordering_wallet, from).await?;
        let chain = ModuleChain {
            code_store: &code_store,
            order_contract: &order_contract,
            nitro: &nitro,
        };
        let lineage = module_lineage(
            &self.release,
            placement,
            &self.daughter_release,
            lease,
            seller_wallet,
            &chain,
        )?;
        (lineage.current_nitro_epoch == self.current_nitro_epoch().await?).then_some(lineage)
    }

    /// Extensions X12, T §22 mode 1: the module recheck at `at` as the parent and the customer
    /// read it, from the Nitro verifier's `deploy.daughter.rechecked`.
    async fn module_recheck(
        &self,
        placement: &Placement,
        lineage: &Lineage,
        at: &Checkpoint,
        boot_sha256: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let Placement::Module {
            ordering_wallet, ..
        } = placement
        else {
            return None;
        };
        let nitro = self
            .current_answers(ordering_wallet, lineage.ordered_at)
            .await?;
        let chain = ModuleChain {
            code_store: &[],
            order_contract: &[],
            nitro: &nitro,
        };
        let epoch = self.current_nitro_epoch().await?;
        let (found, hw) = rechecked_at_epoch(
            &self.release,
            placement,
            lineage,
            boot_sha256,
            &chain,
            epoch,
        )?;
        (found == *at).then_some(hw)
    }

    async fn init_buyer_wallet(&self, key: &SigningKey) -> Outcome {
        sandbox_client::sandbox::outcome(self.events.init_wallet(key.as_bytes()).await)
    }

    fn buyer_wallet(&self, buyer_wallet_pubkey: &[u8; 32]) -> Option<A64> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        sbc3::wallet(network, vector, buyer_wallet_pubkey).ok()
    }

    async fn buyer_wallet_init(&self, buyer_wallet_pubkey: &[u8; 32]) -> Option<Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sbc3::wallet(network, vector, buyer_wallet_pubkey).ok()?;
        let events = self
            .current_events(&wallet, Some(lifecycle::ACCOUNT_INIT))
            .await?;
        lifecycle::buyer_wallet_init(&self.release, buyer_wallet_pubkey, &events)
    }

    /// Extensions X12: the newest proven `tee.sandbox.rekey{binding_sha256,generation,
    /// session_sha256}` that the order itself emitted.
    async fn rekey_binding(&self, lease: &A64) -> Option<(u64, [u8; 32])> {
        let events = self.current_events(lease, Some(REKEY)).await?;
        events
            .iter()
            .rev()
            .find_map(|(event, _)| rekey(event, lease))
    }

    async fn delivery(&self, lease: &A64) -> Option<CommittedDelivery> {
        if !self.current_selection_opens().await {
            return None;
        }
        match self.lifecycle(lease).await? {
            (_, Lifecycle::Active(w), chain_time_s) => Some(CommittedDelivery {
                ends_at: self.cutoff(w.delivered.ends_at).await?,
                delivery: w.delivery,
                carrier: w.carrier,
                chain_time_s,
            }),
            _ => None,
        }
    }
}
