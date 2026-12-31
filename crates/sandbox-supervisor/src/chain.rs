//! The daughter's verified chain reading over events (GOSH Sandbox §§2-5,
//! Interfaces §§4.2-4.3; `TEE_Market.md` 3.1).
//!
//! Every fact comes from an event of the exact contract and its parts: the
//! order's verified funded created event and Terms, its `lease_delivered` with the
//! stamped W4 carrier and the Delivery, its `lease_closed`, and the seller wallet's
//! newest W3 `tee.registration_v2`. A fact that is absent or does not verify is `None`
//! (`503 not_ready`).

use crate::{
    lease::{Chain, CommittedDelivery, Lease, Parent, PendingOrder},
    test_buyer::{self, BuyerInputs, Gate, TestBuyer},
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_client::lifecycle::{observe_lease, Lifecycle};
use sandbox_records::{sbc3, Checkpoint, InferencePolicy, NetworkRelease, Placement, A64};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_seller::{
    avm_events::Event,
    daughter_chain::{
        active_module, admission, code_store, csp_admission, module_lineage, module_wallets,
        nitro_epoch, rechecked_at_epoch, recorded_since, selection, verifier, Lineage, ModuleChain,
        ACCOUNT_INIT, CODE_SELECTED, DAUGHTER_RECHECKED, DEPLOY_RESULT, VERIFIED,
    },
    network::code::current,
    policy_opening::policy_opening,
    sandbox::{Outcome, VerifiedOrder},
};

/// `TEE_Market.md` G12: the event of the stored W3 registration.
pub const REGISTRATION: &str = "tee.registration_v2";

/// Events and the cursor after the last one.
pub type Read = (Vec<Event>, Option<String>);

/// Events of one account, and the daughter's one native send.
#[async_trait]
pub trait Events: Send + Sync {
    /// The events of `account`, of `name` if given, after the cursor `after`.
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<Read, String>;
    /// V12, X12: the answers `name` of the Nitro verifier contract `nitro` since `from`
    /// (`daughter_chain::recorded_since`) after the cursor `after`: its `deploy.result` to the
    /// orders of `wallet` or, of any order, its `deploy.daughter.rechecked`.
    async fn answers(
        &self,
        nitro: &A64,
        _wallet: &A64,
        name: &str,
        from: u64,
        after: Option<String>,
    ) -> Result<Read, String> {
        let (mut rows, after) = self.events(nitro, Some(name), after).await?;
        rows.retain(|event| event.time >= from);
        Ok((rows, after))
    }
    /// M K4: the executables of the selections `rows` of the verifier `contract`, from the network,
    /// else from the image's `files`.
    async fn codes(
        &self,
        _contract: &A64,
        _rows: &[Event],
        files: &[&[u8]],
    ) -> Result<Vec<Arc<[u8]>>, String> {
        Ok(files.iter().map(|file| Arc::from(*file)).collect())
    }
    /// The time of the newest block, sampled before a reading's events (3.1), seconds.
    async fn newest_block_time(&self) -> Result<u64, String>;
    /// Security Protocol S8.2: the external Init of the K1 wallet of the key `seed`
    /// (`NetworkChain::init_wallet`); a reading without a native sender sends nothing.
    async fn init_wallet(
        &self,
        _payer: A64,
        _nonce: [u8; 32],
        _seed: &[u8; 32],
    ) -> Result<(), tee_seller::SendError> {
        Err(tee_seller::SendError::Refused("no native sender".into()))
    }
}

#[async_trait]
impl Events for tee_seller::network::NetworkChain {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<Read, String> {
        self.events(Some(account), name, after).await
    }
    async fn answers(
        &self,
        nitro: &A64,
        wallet: &A64,
        name: &str,
        from: u64,
        after: Option<String>,
    ) -> Result<Read, String> {
        self.module_answers_after(nitro, wallet, name, from, after)
            .await
    }
    async fn codes(
        &self,
        contract: &A64,
        rows: &[Event],
        files: &[&[u8]],
    ) -> Result<Vec<Arc<[u8]>>, String> {
        self.codes(contract, rows, files).await
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        tee_seller::network::NetworkChain::newest_block_time(self).await
    }
    async fn init_wallet(
        &self,
        payer: A64,
        nonce: [u8; 32],
        seed: &[u8; 32],
    ) -> Result<(), tee_seller::SendError> {
        tee_seller::network::NetworkChain::init_wallet(
            self,
            tee_seller::network::WalletDescriptor {
                owner: payer,
                nonce,
                migrate: false,
            },
            seed,
        )
        .await
    }
}

/// Scoped tests read the local stand's native event frames.
#[cfg(feature = "test-stand")]
#[async_trait]
impl Events for tee_seller::stand::StandEvents {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<Read, String> {
        self.account_events(Some(account), name, after).await
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        tee_seller::stand::StandEvents::newest_block_time(self).await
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

/// `TEE_Market.md` W3: the stored registration of `wallet` as its `tee.registration_v2`
/// event carries it, in the 113 bytes that W4 stamps (G12).
pub fn registration(event: &Event, wallet: &A64) -> Option<sbc3::Registration> {
    let fields = [
        ("expires_at", "u64"),
        ("issued_at", "u64"),
        ("miner_pubkey", "data"),
        ("platform", "data"),
        ("release_id", "data"),
        ("tls_spki_sha256", "data"),
        ("wallet_id", "data"),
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
    hex_bytes::<32>(values[6])?;
    if wallet[..32] != wallet[32..] {
        return None;
    }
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

/// What the daughter has read of one scope: its rows and the cursor after the last one. One read of
/// a scope runs at a time.
type Scope = Arc<tokio::sync::Mutex<Read>>;
type AuthorityViews = Mutex<BTreeMap<(A64, Option<&'static str>), Scope>>;

/// Interfaces §4, M W3: the key of the newest registration of a module of `operator`.
pub async fn module_key(
    events: &impl Events,
    release: &NetworkRelease,
    operator: &[u8; 32],
) -> Result<Option<[u8; 32]>, String> {
    let nitro = verifier(release, "nitro").ok_or("invalid market contracts")?;
    let (verified, _) = events.events(&nitro, Some(VERIFIED), None).await?;
    for wallet in module_wallets(&nitro, operator, &verified) {
        let (rows, _) = events.events(&wallet, None, None).await?;
        if let Some((key, _)) = active_module(release, &wallet, operator, &rows) {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// The module of a module placement.
struct Module {
    operator: [u8; 32],
    /// Its `module_pubkey`, and whether an unknown key was refused after this one was read.
    key: Mutex<([u8; 32], bool)>,
}

/// The production [`Chain`] of a daughter.
pub struct ProvedChain<E> {
    release: NetworkRelease,
    /// The K3 release id of this daughter.
    daughter_release: [u8; 32],
    /// The cloud of a direct placement (Security Protocol S2).
    direct_csp: Option<Vec<u8>>,
    module: Option<Module>,
    events: E,
    /// GOSH Sandbox §5: the network inputs of the daughter's test buyer, if it runs one.
    buyer: Option<BuyerInputs>,
    /// K4, T §15: the daughter's platform and the image's `verifier.wasm`, the exact executable of
    /// that platform's verifier from the approved release.
    verifier: Option<(&'static str, Option<Vec<u8>>)>,
    /// The code hash of the last executable that opened a selection for that platform.
    opened: Mutex<Option<[u8; 32]>>,
    nitro_verifier_wasms: Vec<Vec<u8>>,
    authority_views: AuthorityViews,
    newest_time: AtomicU64,
}

/// The rows of the scope `known` with those of `read`, which follow them.
fn extended(known: &mut Read, (rows, after): Read) -> Vec<Event> {
    known.0.extend(rows);
    known.1 = after;
    known.0.clone()
}

impl<E: Events> ProvedChain<E> {
    pub fn new(release: NetworkRelease, daughter_release: [u8; 32], events: E) -> Self {
        Self {
            release,
            daughter_release,
            direct_csp: None,
            module: None,
            events,
            buyer: None,
            verifier: None,
            opened: Mutex::default(),
            nitro_verifier_wasms: Vec::new(),
            authority_views: Mutex::default(),
            newest_time: AtomicU64::default(),
        }
    }

    /// Security Protocol S2, S3: on the direct route the designated miner release and its cloud
    /// also limit this daughter.
    pub fn with_placement(mut self, placement: &Placement) -> Self {
        if let Placement::Vlek { csp_id, .. } = placement {
            self.direct_csp = Some(csp_id.clone());
        }
        self
    }

    /// Interfaces §4: the operator and the key of the module of a module placement.
    pub fn with_module(mut self, module: Option<([u8; 32], [u8; 32])>) -> Self {
        self.module = module.map(|(operator, key)| Module {
            operator,
            key: Mutex::new((key, false)),
        });
        self
    }

    /// Interfaces §4: whether `key` is the module's. A restarted module has a new one, so after
    /// another key the next pass of [`Self::follow`] reads it again.
    pub fn knows_module(&self, key: &[u8; 32]) -> bool {
        let Some(module) = &self.module else {
            return false;
        };
        let mut known = module.key.lock().unwrap_or_else(|e| e.into_inner());
        known.1 |= known.0 != *key;
        known.0 == *key
    }

    /// The module's key again if an unknown one was refused.
    async fn read_module(&self) {
        let Some(module) = &self.module else {
            return;
        };
        let known = || module.key.lock().unwrap_or_else(|e| e.into_inner());
        if !std::mem::take(&mut known().1) {
            return;
        }
        if let Ok(Some(key)) = module_key(&self.events, &self.release, &module.operator).await {
            known().0 = key;
        }
    }

    /// K4, T §15: the daughter's `platform` and the image's `verifier.wasm`, for a selection whose
    /// code the network does not give.
    pub fn with_verifier(mut self, platform: &'static str, wasm: Option<Vec<u8>>) -> Self {
        self.verifier = Some((platform, wasm));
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
        let files: Vec<_> = self
            .nitro_verifier_wasms
            .iter()
            .map(Vec::as_slice)
            .collect();
        let codes = self.events.codes(&verifier, &rows, &files).await.ok()?;
        nitro_epoch(
            &self.release,
            &rows,
            codes.iter().map(|code| &code[..]),
            now,
        )
    }

    fn scope(&self, scope: (A64, Option<&'static str>)) -> Scope {
        let mut views = self
            .authority_views
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        views.entry(scope).or_default().clone()
    }

    /// S3: each decision uses the complete relevant scope: the authenticated rows already read,
    /// which are never read again nor forgotten, and those that follow them now. A failed read
    /// must not renew authority.
    async fn current_events(
        &self,
        account: &A64,
        name: Option<&'static str>,
    ) -> Option<Vec<Event>> {
        let scope = self.scope((*account, name));
        let mut known = scope.lock().await;
        let read = self.events.events(account, name, known.1.clone()).await;
        Some(extended(&mut known, read.ok()?))
    }

    /// The module's answers to the orders of `wallet` since `from`, retained as `current_events`
    /// does.
    async fn current_answers(&self, wallet: &A64, from: u64) -> Option<Vec<Event>> {
        let nitro = verifier(&self.release, "nitro")?;
        let mut answers = Vec::new();
        for name in [DEPLOY_RESULT, DAUGHTER_RECHECKED] {
            let scope = self.scope((*wallet, Some(name)));
            let mut known = scope.lock().await;
            let after = known.1.clone();
            let read = self.events.answers(&nitro, wallet, name, from, after).await;
            answers.extend(extended(&mut known, read.ok()?));
        }
        Some(answers)
    }

    /// GOSH Sandbox S3, M K4: the current selection of the daughter's platform verifier opens
    /// with its executable for that platform. Otherwise new sensitive operations are
    /// refused; the cutoff C does not depend on it.
    async fn current_selection_opens(&self) -> bool {
        let Some((platform, file)) = &self.verifier else {
            return false;
        };
        let Some(verifier) = verifier(&self.release, platform) else {
            return false;
        };
        // X12: read the complete named selection scope, and only fall back to
        // Init if no selection has ever been observed. S3: current_events
        // keeps a previously proved selection, even at an empty replay.
        let Some(mut rows) = self.current_events(&verifier, Some(CODE_SELECTED)).await else {
            return false;
        };
        if rows.is_empty() {
            let Some(init) = self.current_events(&verifier, Some(ACCOUNT_INIT)).await else {
                return false;
            };
            // A concurrent decision may have observed a selection while Init
            // was being read. Do not authorize the superseded Init in that case.
            let selections = self.scope((verifier, Some(CODE_SELECTED)));
            if !selections.lock().await.0.is_empty() {
                return false;
            }
            rows = init;
        }
        let opened = || self.opened.lock().unwrap_or_else(|e| e.into_inner());
        let known = *opened();
        if known.is_some_and(|code| selection(&verifier, &rows, &code).is_some()) {
            return true;
        }
        let files: Vec<_> = file.iter().map(Vec::as_slice).collect();
        let codes = self.events.codes(&verifier, current(&rows), &files).await;
        let Some(code) = codes.ok().and_then(|codes| codes.last().cloned()) else {
            return false;
        };
        let code_hash = sandbox_records::crypto::blake3(&code);
        let opening = policy_opening(&code, &code_hash);
        if !opening.is_some_and(|o| o.scope.split(':').next() == Some(platform))
            || selection(&verifier, &rows, &code_hash).is_none()
        {
            return false;
        }
        *opened() = Some(code_hash);
        true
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
        let mut events = self.current_events(lease, None).await?;
        let payer = events.iter().find_map(tee_seller::sandbox::funding_payer)?;
        events.extend(
            self.current_events(
                &payer,
                Some(tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT),
            )
            .await?,
        );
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
    /// the earlier K3 `retire_at` of the daughter release or, on the direct route, of its
    /// designated miner release; `None` while a K3 admission of these is unknown.
    async fn cutoff(&self, paid_end: u64) -> Option<u64> {
        let k3 = code_store(&self.release)?;
        let events = self.current_events(&k3, None).await?;
        let admission = admission(&k3, &self.daughter_release, &events)?;
        let mut cutoff = admission.retire_at.map_or(paid_end, |at| at.min(paid_end));
        if let Some(csp_id) = &self.direct_csp {
            let miner = admission.vlek_miner_release?;
            let (csp_ids, retire_at) = csp_admission(&k3, &miner, &events, &mut Vec::new())?;
            if !csp_ids.iter().any(|id| id.as_bytes() == csp_id) {
                // Security Protocol S2: no continuation once the release leaves this cloud out.
                return Some(0);
            }
            cutoff = retire_at.map_or(cutoff, |at| at.min(cutoff));
        }
        Some(cutoff)
    }

    /// GOSH Sandbox S3, §5: one reading advances the lease's chain time and lowers its cutoff to a
    /// known retirement; a verified CLOSED stops the lease. M 3.1: a reading starts every `idle`,
    /// and per `block`, the network's block production time, while the daughter waits for the
    /// effect of its own message. An unknown view neither extends nor ends the existing cutoff.
    /// Before that, the inference wallet's Init once its address is funded (Security Protocol
    /// S8.2). A pass also reads the module's key again if an unknown one was refused (Interfaces
    /// §4).
    pub async fn follow(&self, lease: Arc<Lease>, idle: Duration, block: Duration) {
        loop {
            // An assignment can come during the idle pause and shortens it.
            let started = tokio::time::Instant::now();
            loop {
                tokio::time::sleep(block.min(idle)).await;
                if lease.waiting_for_effect() || started.elapsed() >= idle {
                    break;
                }
            }
            self.read_module().await;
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
                    lease.refresh_buyer().await;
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
        wallet_id: [u8; 32],
        seed: &[u8; 32],
        policy: InferencePolicy,
        gate: Arc<Gate>,
    ) -> Option<TestBuyer> {
        test_buyer::start(self.buyer.as_ref()?, wallet_id, seed, policy, gate).await
    }
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        if !self.current_selection_opens().await {
            return None;
        }
        match self.lifecycle(lease).await? {
            (order, Lifecycle::Pending, chain_time_s) => Some(PendingOrder {
                payer: order.payer,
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
        let event = events.last()?;
        let registration = registration(event, seller_wallet)?;
        let id = hex_bytes::<32>(event.fields.last()?.value.as_deref()?)?;
        if self.release.seller_wallet(&id).ok()? != *seller_wallet {
            return None;
        }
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

    async fn init_buyer_wallet(&self, payer: A64, nonce: [u8; 32], key: &SigningKey) -> Outcome {
        sandbox_client::sandbox::outcome(
            self.events.init_wallet(payer, nonce, key.as_bytes()).await,
        )
    }

    fn buyer_wallet(&self, wallet_id: &[u8; 32]) -> Option<A64> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        sbc3::wallet(network, vector, wallet_id).ok()
    }

    async fn buyer_wallet_init(
        &self,
        payer: A64,
        lease: A64,
        identity: sandbox_records::BuyerWalletIdentity,
        wallet_id: &[u8; 32],
    ) -> Option<Checkpoint> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let wallet = sbc3::wallet(network, vector, wallet_id).ok()?;
        let events = self.current_events(&wallet, None).await?;
        tee_seller::daughter_chain::prepared_buyer(&self.release, &payer, &lease, identity, &events)
    }

    async fn buyer_authorized(
        &self,
        payer: A64,
        lease: A64,
        identity: sandbox_records::BuyerWalletIdentity,
    ) -> bool {
        let Some(wallet) = self.buyer_wallet(&identity.wallet_id()) else {
            return false;
        };
        let Some(events) = self.current_events(&wallet, None).await else {
            return false;
        };
        tee_seller::daughter_chain::buyer_authorized(
            &self.release,
            &payer,
            &lease,
            identity,
            &events,
        )
    }

    /// Extensions X12: the newest `tee.sandbox.rekey` that the order itself emitted.
    async fn rekey_binding(&self, lease: &A64) -> Option<(u64, [u8; 32])> {
        let events = self.current_events(lease, Some(REKEY)).await?;
        let rekeyed = events.iter().rev().find_map(|event| rekey(event, lease))?;
        Some((rekeyed.generation, rekeyed.binding_sha256))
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
