//! GOSH Sandbox §§1-5 and Interfaces §4: the seller's run of the orders that select it through
//! each lifecycle step, its restart in every phase, an order of another seller that is never
//! provisioned, a close before delivery and the unknown outcomes that never start a second paid
//! action.

use super::*;
use crate::avm_events::EventField;
use crate::daughter::Daughter;
use crate::daughter_chain::Lineage;
use ed25519_dalek::SigningKey;
use sandbox_records::sbc3::{report_data, Certificate, Preimage, STAGE_BOOT};
use sandbox_records::{
    Artifacts, Checkpoint, Launch, Profile, ProfileEntry, ReferralPolicy, Rekey,
    RekeyAuthorization, RekeyEvidence, RekeyOpening, RekeyStart, SandboxRekey, Scope,
    ServiceBinding, Source, Terms,
};
use std::sync::{Arc, Mutex};

mod sandbox_orders_tests;

/// S8.4: a configured storage funding other than the image's usual one.
const STORAGE: sandbox::StorageFunding = sandbox::StorageFunding {
    attachment: 700_000_007,
    interval_s: 500_000,
};
const SELLER_WALLET: A64 = [0x51; 64];
const OTHER_WALLET: A64 = [0x52; 64];
const RELEASE_ID: [u8; 32] = [0x71; 32];
const CSP: &[u8] = b"csp";
const SPKI: [u8; 32] = [13; 32];
/// The seeds of the seller, of its ordering wallet, the original allocation key, and of the miner.
const SELLER: u8 = 0x61;
const ORDERING: u8 = 0x41;
const MINER: u8 = 0x7d;

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],

        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn artifacts() -> Artifacts {
    Artifacts {
        rootfs_sha256: [9; 32],
        runsc_sha256: [10; 32],
        enforcement_sha256: [11; 32],
    }
}

fn inputs() -> Inputs {
    Inputs {
        release: release(),
        manifest: DaughterManifest {
            network_release_sha256: [2; 32],
            release_id: RELEASE_ID,
            launch: Launch::Uki {
                image_sha256: RELEASE_ID,
                measurements: Vec::new(),
                vlek_miner_release: Some([0x33; 32]),
            },
            service_binding: ServiceBinding {
                service_package: [3; 32],
                order_package: [4; 32],
            },
            source: Source {
                snapshot_hash: [5; 32],
                build_inputs_sha256: [6; 32],
            },
            build_evidence_sha256: [7; 32],
            hosting_profiles: vec![sandbox_records::HostingProfile {
                provider_id: "vpsbg".into(),
                route: sandbox_records::Route::Module,
                platform: "snp".into(),
                launch: "uki".into(),
                adapter_release_id: [0x41; 32],
                artifact_release_ids: vec![RELEASE_ID],
                api_manifest_sha256: [0x42; 32],
            }],
            profiles: vec![ProfileEntry {
                profile: profile(),
                artifacts: artifacts(),
            }],
        },
        seller_wallet: SELLER_WALLET,
        seller_wallet_id: key(SELLER),
        seller_operational_key: key(SELLER),
        parent_addresses: Vec::new(),
        wallet_init_funding: 1_010 + crate::ACCOUNT_START + tee_market_api::WALLET_BOOSTS_FUNDING,
        storage: STORAGE,
    }
}

fn config(enabled: bool, slots: u64) -> SandboxConfigure {
    SandboxConfigure {
        enabled,
        profile: profile(),
        min_price_per_second: 5,
        slots,
    }
}

fn order(seed: u8) -> VerifiedOrder {
    let terms = Terms {
        customer_pubkey: key(1),
        profile: profile(),
        seconds: 60,
        price_per_second: 5,
        access_key: key(2),
        byop: false,
        seller_wallet: SELLER_WALLET,
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    };
    VerifiedOrder {
        funding_wallet: crate::sandbox::tests::test_funder(),
        payer: inputs()
            .release
            .seller_wallet(&crate::sandbox::tests::test_funder().wallet_id)
            .unwrap(),
        order: [seed; 64],
        rent: terms.rent().unwrap(),
        terms_sha256: terms.sha256(),
        terms,
        nonce: [seed; 32],
        init_hash: [0x19; 32],
    }
}

/// An order of this seller with native inference (Interfaces §2 Terms).
fn inference_order(seed: u8) -> VerifiedOrder {
    let mut order = order(seed);
    order.terms.inference = Some(sandbox_records::TermsInference {
        recovery_key: [9; 32],
        inference_policy: sandbox_records::InferencePolicy {
            models: vec!["m".into()],
            providers: vec!["https://api.x.ai/v1".into()],
            max_input_price: 1,
            max_cached_price: 1,
            max_output_price: 1,
            max_total_spend: 1,
            max_tokens_per_request: 1,
            secure_required: false,
            receipt_required: false,
        },
    });
    order.terms_sha256 = order.terms.sha256();
    order
}

/// The inference wallet key of the daughter of `order`, `key(0x62)` for the order 0x45.
fn wallet_key(order: &A64) -> [u8; 32] {
    crate::daughter_chain::session_wallet_id(&self::order(order[0]).payer, order)
}

fn origin(seed: u8) -> Origin {
    Origin::parse(&format!("https://203.0.113.{seed}:8700")).unwrap()
}

fn vlek(seed: u8) -> Placed {
    Placed {
        placement: Placement::Vlek {
            hosting_profile_sha256: [0x9d; 32],
            csp_id: CSP.to_vec(),
            allocation_id: vec![seed],
        },
        endpoint: origin(seed),
        lineage: None,
    }
}

fn field(name: &str, kind: &str, value: &str) -> EventField {
    EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value.into()),
    }
}

/// The block time of every event of an order.
const EVENT_TIME: u64 = 2_000;

fn order_event(order: &A64, name: &str, fields: Vec<EventField>) -> Event {
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "bb".repeat(32),
        lt: "8".into(),
        time: EVENT_TIME,
        seq: 0,
        kind: "EXTERNAL".into(),
        // The order contract's class of these events, `common::EVENT_CLASS`.
        event_class: "1300".into(),
        event_name: name.into(),
        topics: vec![hex::encode(order)],
        fields,
        parts: Vec::new(),
    }
}

/// The order's `lease_delivered`, which only the delivery of its selected seller produces.
fn delivered(order: &A64, ends_at: u64) -> Event {
    delivered_of(order, ends_at, &[0x0d; 32])
}

/// The `lease_delivered` of the Delivery `digest`.
fn delivered_of(order: &A64, ends_at: u64, digest: &[u8; 32]) -> Event {
    let seller = format!(
        "{}:{}",
        hex::encode(&SELLER_WALLET[..32]),
        hex::encode(&SELLER_WALLET[32..])
    );
    order_event(
        order,
        sandbox::LEASE_DELIVERED,
        vec![
            field("data_sha256", "data", &hex::encode(digest)),
            field("ends_at", "u64", &ends_at.to_string()),
            field("rent", "u128", "300"),
            field("seller_wallet", "address", &seller),
            field("starts_at", "u64", "100"),
        ],
    )
}

fn release_requested(order: &A64, operator: [u8; 32], r2: u64) -> Event {
    order_event(
        order,
        sandbox::RELEASE_REQUESTED,
        vec![
            field("operator", "data", &hex::encode(operator)),
            field("order", "u64", &r2.to_string()),
        ],
    )
}

fn closed(order: &A64) -> Event {
    order_event(
        order,
        sandbox::LEASE_CLOSED,
        vec![
            field("closed_at", "u64", "200"),
            field("delivered", "u64", "0"),
            field("ends_at", "u64", "0"),
            field("paid", "u128", "0"),
            field("refund", "u128", "300"),
            field("rent_refund", "u128", "300"),
            field("starts_at", "u64", "0"),
        ],
    )
}

/// The chain, the wallet and the measured signer.
#[derive(Default)]
struct MarketState {
    protected: Option<serde_json::Value>,
    store_failed: bool,
    orders: Vec<VerifiedOrder>,
    events: BTreeMap<A64, Vec<Event>>,
    sent: Vec<WalletCall>,
    /// Outcomes of the next sends by method; `Accepted` when none is queued.
    outcomes: BTreeMap<String, Vec<Outcome>>,
    signed: Vec<String>,
    /// The Assignment the measured signer retains for each order: its Boot and challenge
    /// (Security Protocol S4).
    retained: BTreeMap<A64, ([u8; 32], [u8; 32])>,
    /// The Decision of each signature.
    decisions: Vec<Decision>,
    /// What each LEASE_DELIVERED request named.
    delivered: Vec<(Delivery, DeliveryEvidence, Decision)>,
    now: u64,
    /// A refusal of the measured signer, `assignment` or `delivered`, or `garbled` assignment
    /// signature or `unbound` certificate answer, or `lost`, an assignment signature whose answer
    /// does not arrive; and order reads that fail.
    sign_fault: Option<&'static str>,
    reads_fail: bool,
    /// The seller wallet's `tee.call.failed` rows (M G11).
    failures: Vec<Event>,
    /// The proved `configured` rows of the seller's service and of others (GOSH Sandbox §1).
    configured: Vec<Event>,
    configuration_unavailable: bool,
    /// The reads and the sends so far, and those of them that stay without an answer.
    requests: usize,
    unanswered: std::ops::Range<usize>,
    /// The nonces of the sends without an answer.
    unknown: Vec<u64>,
    /// The sends the accepting node reports definitively unconsumed.
    unconsumed: Vec<u64>,
    /// The nonces of the seller wallet's `tee.wallet.sent`; the failing read of them.
    executed: Vec<u64>,
    executed_unknown: bool,
    funded_accounts: Vec<A64>,
    /// How far the guest clock `now` is ahead of the chain, whose time can be unknown.
    clock_ahead: u64,
    chain_unknown: bool,
    /// The chain's time at each send, when its wallet runs it if ever. For each read of the nonces:
    /// how long after that time it begins, and the seconds that it covers by the guest clock.
    sent_at: Vec<u64>,
    begins: Vec<i64>,
    covered: Vec<u64>,
    /// The order contract answers `sandbox.release_daughter`: a value below the reserve it debits
    /// is refused (G11 `NOT_COVERED`), any other commits `release_requested`.
    orders_answer_releases: bool,
    /// The block production time, the start of each discovery read and a delay of the next one.
    period: std::time::Duration,
    reads_at: Vec<tokio::time::Instant>,
    slow: Option<std::time::Duration>,
    /// How many of the next discovery reads fail.
    discovery_fails: usize,
    /// The proved Init of the inference wallet of each key (Interfaces §4.3).
    wallet_inits: BTreeMap<[u8; 32], Checkpoint>,
    /// The proved module recheck: its checkpoint and hardware, and the Boot it rechecked.
    recheck: Option<(Checkpoint, [u8; 32], [u8; 32])>,
    /// K4: the current Nitro epoch, `None` inside when a selection does not open; 0 unless set.
    nitro_epoch: Option<Option<u64>>,
    /// S8.4: the node's storage state of the order, paid through `now` unless set.
    rent: Option<Result<Option<Rent>, String>>,
    /// §2: the current SHELL balance of the orders, ample unless set; `rent` states their storage.
    balance: Option<Result<u128, String>>,
    /// The orders without money, and the wallet of another seller than `SELLER_WALLET`.
    poor: Vec<A64>,
    seller: Option<A64>,
    /// S4: the time of the seller's current registration, and an order event that the chain
    /// commits before its next read.
    registered_at: u64,
    /// How many of the next reads of the registration fail.
    registration_fails: usize,
    before_registration: Option<Event>,
    /// W4: the expiry of the seller wallet's current registration, `None` inside without one; far in
    /// the future unless set.
    registered_until: Option<Option<u64>>,
}

impl MarketState {
    fn unanswered(&mut self) -> bool {
        self.requests += 1;
        self.unanswered.contains(&(self.requests - 1))
    }
}

#[derive(Clone, Default)]
struct FakeMarket(Arc<Mutex<MarketState>>, Arc<Assignments>);

impl FakeMarket {
    fn state(&self) -> std::sync::MutexGuard<'_, MarketState> {
        self.0.lock().unwrap()
    }
    fn seller(&self) -> A64 {
        self.state().seller.unwrap_or(SELLER_WALLET)
    }
    fn event(&self, event: Event) {
        let order = order_of(&event);
        self.state().events.entry(order).or_default().push(event);
    }
    /// GOSH Sandbox §1: the service `service` commits `config`.
    fn configured_at(&self, service: &A64, config: SandboxConfigure) {
        let event = order_event(
            service,
            sandbox::CONFIGURED,
            vec![
                field("enabled", "u64", if config.enabled { "1" } else { "0" }),
                field(
                    "min_price_per_second",
                    "u128",
                    &config.min_price_per_second.to_string(),
                ),
                field(
                    "profile",
                    "data",
                    &hex::encode(config.profile.to_canonical()),
                ),
                field("slots", "u64", &config.slots.to_string()),
            ],
        );
        self.state().configured.push(event);
    }
    /// GOSH Sandbox §1: the seller's own service commits `config`.
    fn configure(&self, config: SandboxConfigure) {
        let service = sandbox::service_address(&release(), &key(0x61)).unwrap();
        self.configured_at(&service, config);
    }
    fn sends(&self, method: &str) -> usize {
        self.state()
            .sent
            .iter()
            .filter(|c| c.method == method)
            .count()
    }
    /// M G11: the refusal of the last call of `method` to `to`, named by its W1 ingress nonce;
    /// with no such call, by a nonce that names no call.
    fn failed(&self, to: &A64, method: &str, status: u32) {
        let nonce = self
            .state()
            .sent
            .iter()
            .rposition(|c| c.method == method && c.to == *to)
            .map_or(0, |i| i as u64 + 1);
        self.failed_nonce(to, nonce, status);
    }
    /// M D3: the historical method-only `tee.call.failed` of a call `method` to `to`.
    fn failed_method(&self, to: &A64, method: &str, status: u32) {
        let to = format!("{}:{}", hex::encode(&to[..32]), hex::encode(&to[32..]));
        let event = order_event(
            &SELLER_WALLET,
            sandbox::CALL_FAILED,
            vec![
                field(
                    "method",
                    "u64",
                    &crate::calls::call_method_id(method).to_string(),
                ),
                field("status", "u64", &status.to_string()),
                field("to", "address", &to),
            ],
        );
        self.state().failures.push(event);
    }
    /// M G11: the refusal of the call with W1 ingress nonce `nonce` to `to`.
    fn failed_nonce(&self, to: &A64, nonce: u64, status: u32) {
        let to = format!("{}:{}", hex::encode(&to[..32]), hex::encode(&to[32..]));
        let event = order_event(
            &SELLER_WALLET,
            sandbox::CALL_FAILED,
            vec![
                field("nonce", "u64", &nonce.to_string()),
                field("status", "u64", &status.to_string()),
                field("to", "address", &to),
            ],
        );
        self.state().failures.push(event);
    }
    /// The W1 ingress nonce of the last call of `method`.
    fn nonce_of(&self, method: &str) -> u64 {
        let sent = &self.state().sent;
        sent.iter().rposition(|c| c.method == method).unwrap() as u64 + 1
    }
    fn next(&self, method: &str, outcome: Outcome) {
        self.state()
            .outcomes
            .entry(method.into())
            .or_default()
            .push(outcome);
    }
}

fn order_of(event: &Event) -> A64 {
    let mut order = [0; 64];
    hex::decode_to_slice(&event.topics[0], &mut order).unwrap();
    order
}

#[async_trait]
impl Market for FakeMarket {
    fn assignments(&self) -> &Assignments {
        &self.1
    }
    async fn save_assignments(&self) -> bool {
        let mut state = self.state();
        if state.store_failed {
            return false;
        }
        state.protected = self.1.snapshot();
        true
    }

    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<VerifiedOrder>, Option<String>), String> {
        let slow = {
            let mut state = self.state();
            state.reads_at.push(tokio::time::Instant::now());
            state.slow.take()
        };
        if let Some(slow) = slow {
            tokio::time::sleep(slow).await;
        }
        let mut state = self.state();
        if state.discovery_fails > 0 {
            state.discovery_fails -= 1;
            return Err("unavailable".into());
        }
        if state.unanswered() {
            return Err("unavailable".into());
        }
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        let orders = state.orders[from..].to_vec();
        Ok((orders, Some(state.orders.len().to_string())))
    }
    async fn order_events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        let mut state = self.state();
        if state.unanswered() || state.reads_fail {
            return Err("unavailable".into());
        }
        // The order's own `order_created` comes first, the decision checkpoint of its signing.
        let created = order_event(order, sandbox::ORDER_CREATED, Vec::new());
        let mut all = vec![created];
        all.extend(state.events.get(order).cloned().unwrap_or_default());
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        Ok((all[from..].to_vec(), Some(all.len().to_string())))
    }
    async fn call_failures(
        &self,
        wallet: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        assert_eq!(*wallet, self.seller());
        let mut state = self.state();
        if state.unanswered() {
            return Err("unavailable".into());
        }
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        let all = &state.failures;
        Ok((all[from..].to_vec(), Some(all.len().to_string())))
    }
    async fn configured(
        &self,
        service: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        let mut state = self.state();
        if state.unanswered() || state.configuration_unavailable {
            return Err("unavailable".into());
        }
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        let all: Vec<Event> = state.configured[from..]
            .iter()
            .filter(|e| e.src_account == hex::encode(&service[32..]))
            .cloned()
            .collect();
        Ok((all, Some(state.configured.len().to_string())))
    }
    async fn send(&self, call: WalletCall) -> Submission {
        let (outcome, nonce) = {
            let mut state = self.state();
            let usual = match state.unanswered() {
                true => Outcome::Unknown,
                false => Outcome::Accepted,
            };
            let outcome = state
                .outcomes
                .get_mut(&call.method)
                .filter(|queue| !queue.is_empty())
                .map_or(usual, |queue| queue.remove(0));
            let chain = state.now.saturating_sub(state.clock_ahead);
            state.sent_at.push(chain);
            if outcome == Outcome::Accepted && call.method == "receive" {
                state.funded_accounts.push(call.to);
            }
            state.sent.push(call.clone());
            let nonce = state.sent.len() as u64;
            if outcome == Outcome::Unknown {
                state.unknown.push(nonce);
            }
            (outcome, nonce)
        };
        if call.method == "sandbox.release_daughter"
            && outcome == Outcome::Accepted
            && self.state().orders_answer_releases
        {
            if call.value <= sandbox::RELEASE_RESERVE {
                let status = tee_market_api::status::NOT_COVERED;
                self.failed(&call.to, &call.method, status);
            } else {
                let bytes = hex::decode(call.body["bytes"].as_str().unwrap()).unwrap();
                let r = SandboxReleaseDaughter::from_canonical(&bytes).unwrap();
                self.event(release_requested(&call.to, r.operator, r.order));
            }
        }
        Submission {
            outcome,
            nonce: Some(nonce),
            status: (outcome == Outcome::Unknown).then(|| ("node".into(), nonce.to_string())),
        }
    }

    async fn not_consumed(&self, node: &str, message_hash: &str) -> bool {
        assert_eq!(node, "node");
        self.state()
            .unconsumed
            .contains(&message_hash.parse().unwrap())
    }
    async fn funded_before(&self, wallet: &A64, to: &A64, since: u64) -> Result<bool, String> {
        assert_eq!(*wallet, self.seller());
        let state = self.state();
        if state.executed_unknown {
            return Err("unavailable".into());
        }
        assert_eq!(since, EVENT_TIME);
        Ok(state.funded_accounts.contains(to))
    }
    async fn executed(
        &self,
        wallet: &A64,
        (nonce, _): (u64, &A64),
        from: u64,
    ) -> Result<Option<bool>, String> {
        assert_eq!(*wallet, self.seller());
        let mut state = self.state();
        let covered = state.now - from;
        state.covered.push(covered);
        let begins = from as i64 - state.sent_at[nonce as usize - 1] as i64;
        state.begins.push(begins);
        if state.unanswered() || state.executed_unknown {
            return Err("unavailable".into());
        }
        let executed = &state.executed;
        let own = executed.contains(&nonce);
        Ok((own || executed.iter().any(|later| *later > nonce)).then_some(own))
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<Checkpoint> {
        self.state().wallet_inits.get(key).copied()
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        self.state().nitro_epoch.unwrap_or(Some(0))
    }
    async fn module_recheck(
        &self,
        _placement: &Placement,
        lineage: &Lineage,
        boot_sha256: &[u8; 32],
    ) -> Option<(Checkpoint, [u8; 32])> {
        assert_eq!(Some(lineage), module().lineage.as_ref());
        let (at, hw, boot) = self.state().recheck?;
        (boot == *boot_sha256).then_some((at, hw))
    }
    async fn rent(&self, _account: &A64) -> Result<Option<Rent>, String> {
        let mut state = self.state();
        if state.unanswered() {
            return Err("unavailable".into());
        }
        let paid = Rent {
            last_paid: state.now.max(1) as u32,
            ..Rent::default()
        };
        state.rent.clone().unwrap_or(Ok(Some(paid)))
    }
    async fn funds(&self, order: &A64) -> Result<Option<(u128, Rent)>, String> {
        let rent = self.rent(order).await?;
        let balance = {
            let state = self.state();
            match state.poor.contains(order) {
                true => 0,
                false => state.balance.clone().unwrap_or(Ok(u128::MAX))?,
            }
        };
        Ok(rent.map(|rent| (balance, rent)))
    }
    async fn registration(&self, wallet: &A64) -> Option<Registered> {
        assert_eq!(*wallet, self.seller());
        if self.state().unanswered() {
            return None;
        }
        if self.state().registration_fails > 0 {
            self.state().registration_fails -= 1;
            return None;
        }
        let before = self.state().before_registration.take();
        if let Some(event) = before {
            self.event(event);
        }
        let at = self.state().registered_at;
        let mut registration = [0; sbc3::REGISTRATION_LEN];
        registration[97..105].copy_from_slice(&at.to_le_bytes());
        let expires_at = self.state().registered_until.unwrap_or(Some(u64::MAX))?;
        registration[105..].copy_from_slice(&expires_at.to_le_bytes());
        Some((registration, ([0x77; 32], at)))
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        let mut state = self.state();
        if state.unanswered() || state.chain_unknown {
            return Err("unavailable".into());
        }
        Ok(state.now.saturating_sub(state.clock_ahead))
    }
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        let mut r = Reader::new(&request).unwrap();
        let mut o = r.obj().unwrap();
        let data = o.key("data").unwrap();
        let mut d = data.obj().unwrap();
        let fault = self.state().sign_fault;
        if d.has("certificate") {
            // Security Protocol S4 REKEY_START: {certificate,delivery,start}.
            let _: [u8; sbc3::CARRIER_LEN] = d.key("certificate").unwrap().hex().unwrap();
            Delivery::decode(d.key("delivery").unwrap()).unwrap();
            RekeyStart::decode(d.key("start").unwrap()).unwrap();
            d.end().unwrap();
            self.state().signed.push("REKEY_START".into());
            return Some(format!("{{\"signature\":\"{}\"}}", "79".repeat(64)).into_bytes());
        }
        if d.has("authorization") {
            // Security Protocol S4 REKEY_AUTHORIZE: {authorization,boot,certificate,delivery,
            // session}.
            RekeyAuthorization::decode(d.key("authorization").unwrap()).unwrap();
            AttestationOpening::<Boot>::decode(d.key("boot").unwrap()).unwrap();
            let _: [u8; sbc3::CARRIER_LEN] = d.key("certificate").unwrap().hex().unwrap();
            Delivery::decode(d.key("delivery").unwrap()).unwrap();
            AttestationOpening::<Session>::decode(d.key("session").unwrap()).unwrap();
            d.end().unwrap();
            self.state().signed.push("REKEY_AUTHORIZE".into());
            return Some(format!("{{\"signature\":\"{}\"}}", "78".repeat(64)).into_bytes());
        }
        if d.has("decision") {
            if fault == Some("delivered") {
                return None;
            }
            // Security Protocol S4: {decision,order_init,lease_nonce,delivery,evidence}.
            let decision = Decision::decode(d.key("decision").unwrap()).unwrap();
            let mut delivery = Delivery::decode(d.key("delivery").unwrap()).unwrap();
            let evidence = DeliveryEvidence::decode(d.key("evidence").unwrap()).unwrap();
            let _: [u8; 32] = d.key("lease_nonce").unwrap().hex().unwrap();
            sandbox_records::OrderInitV2::decode(d.key("order_init").unwrap()).unwrap();
            d.end().unwrap();
            if !self.state().retained.contains_key(&delivery.manifest.lease) {
                return None;
            }
            // S4: the core signs no decision before its registration, nor for another view.
            assert_eq!(evidence.session_view.decision_block, decision.block_id);
            let registration = sbc3::Registration(decision.registration);
            if registration.issued_at() > decision.checkpoint_time {
                return None;
            }
            let named = (delivery.clone(), evidence, decision);
            self.state().delivered.push(named);
            if fault == Some("unbound") {
                delivery.attestation_challenge = [0; 32];
            }
            let order: A64 = o.key("destination").unwrap().hex().unwrap();
            self.state().signed.push("LEASE_DELIVERED".into());
            self.state().decisions.push(decision);
            use ed25519_dalek::Signer;
            let inputs = inputs();
            let preimage = Preimage {
                kind: sbc3::LEASE_DELIVERED,
                scope: sbc3::scope(&inputs.release.network, &order, &self.seller()),
                issued_at: decision.checkpoint_time,
                digest: delivery.sha256(),
                aux: inputs.seller_wallet_id,
            };
            let digest = sandbox_records::crypto::sha256(&preimage.to_bytes());
            let certificate = Certificate {
                preimage,
                signature: SigningKey::from_bytes(&[MINER; 32])
                    .sign(&digest)
                    .to_bytes(),
            };
            return Some(
                format!(
                    "{{\"certificate\":\"{}\"}}",
                    hex::encode(certificate.to_bytes())
                )
                .into_bytes(),
            );
        }
        match fault {
            Some("assignment") => return None,
            Some("garbled") => return Some(br#"{"signature":"77"}"#.to_vec()),
            _ => {}
        }
        // Security Protocol S4: {assignment_pubkey,assignment_signature,boot,challenge,decision,
        // lease_nonce,order_init,parent_addresses,salt}; one Assignment of an order.
        let _: [u8; 32] = d.key("assignment_pubkey").unwrap().hex().unwrap();
        let _: [u8; 64] = d.key("assignment_signature").unwrap().hex().unwrap();
        let boot = Boot::decode(d.key("boot").unwrap()).unwrap();
        let challenge: [u8; 32] = d.key("challenge").unwrap().hex().unwrap();
        let decision = Decision::decode(d.key("decision").unwrap()).unwrap();
        let _: [u8; 32] = d.key("lease_nonce").unwrap().hex().unwrap();
        let order_init =
            sandbox_records::OrderInitV2::decode(d.key("order_init").unwrap()).unwrap();
        d.key("parent_addresses")
            .unwrap()
            .array(Reader::string)
            .unwrap();
        let _: [u8; 32] = d.key("salt").unwrap().hex().unwrap();
        d.end().unwrap();
        assert_eq!(decision.terms_sha256, order_init.order.terms.sha256());
        // S4: at the order's creation, or at the registration when that is later.
        let registered_at = sbc3::Registration(decision.registration).issued_at();
        assert_eq!(decision.checkpoint_time, registered_at.max(EVENT_TIME));
        let order: A64 = o.key("destination").unwrap().hex().unwrap();
        let signed = (boot.sha256(), challenge);
        if *self.state().retained.entry(order).or_insert(signed) != signed {
            return None;
        }
        self.state().signed.push("ASSIGNMENT".into());
        self.state().decisions.push(decision);
        if fault == Some("lost") {
            return None;
        }
        let byte = if fault == Some("different_assignment") {
            "78"
        } else {
            "77"
        };
        Some(format!("{{\"signature\":\"{}\"}}", byte.repeat(64)).into_bytes())
    }
    fn now_s(&self) -> u64 {
        self.state().now
    }
    fn block_production(&self) -> std::time::Duration {
        self.state().period
    }
}

/// The hosting route: resources by rental identity and the daughters behind them.
#[derive(Default)]
struct HostingState {
    resources: BTreeMap<[u8; 32], Placed>,
    /// The accepted or unknown provisioning attempts without a resource.
    attempts: Vec<[u8; 32]>,
    /// The rentals for which a call of an earlier run can still be executed.
    earlier: Vec<[u8; 32]>,
    /// Whether the daughter release of the attempts retired.
    retired: bool,
    /// The reason of the incurable failure.
    failed: Option<String>,
    /// The resource a provisioning attempt creates, if any.
    creates: Option<Placed>,
    outcomes: Vec<Outcome>,
    provisions: usize,
    close_during_send: Option<FakeMarket>,
    cleaned: Vec<A64>,
    /// Whether the route confirms the disposal of an attempt without a placement.
    disposes: bool,
    submissions: Vec<Vec<u8>>,
    /// The daughter's state by endpoint allocation: its assigned scope once submitted.
    assigned: BTreeMap<Vec<u8>, Assignment>,
    /// The parent's addresses and the salt submitted with each Assignment (Interfaces §4.2).
    parent_addresses: Vec<(Vec<String>, [u8; 32])>,
    /// The assign challenges issued, each connection its own (Interfaces §4.2).
    assign_challenges: u8,
    pending: BTreeMap<Vec<u8>, ([u8; 32], Boot)>,
    /// Whether the Session the daughter attests names another Boot.
    wrong_session: bool,
    /// One fault of the daughter or the hosting route (see `FakeDaughter::post`, `co_sign` and
    /// `clean`).
    fault: Option<&'static str>,
    /// The daughter at this endpoint gives no `connection`, no `answer` on it, or no `session`.
    silent: Option<(Origin, &'static str)>,
    /// The daughter of this placement answers nothing on this path, or no connection.
    unanswering: Option<(Placed, &'static str)>,
    /// An order event the chain commits while the daughter answers the Boot challenge.
    during_boot: Option<(FakeMarket, Event)>,
    /// The daughters serve inference orders: the Session names the inference wallet key
    /// `wallet_key`, and the final Session waits for `wallet_init` (Security Protocol S8.2).
    inference: bool,
    wallet_init: bool,
    /// The orders whose Terms are not those of `order` or `inference_order`.
    orders: Vec<VerifiedOrder>,
    /// The original evidence handoffs the daughter acknowledged (Extensions X12.2): the
    /// Delivery, the evidence and the Decision.
    handoffs: Vec<(Delivery, DeliveryEvidence, Decision)>,
    /// The exact bytes of each handoff.
    handed: Vec<Vec<u8>>,
    /// Extensions X12: the candidate key the daughter serves new connections with, and the
    /// rekey authorizations it consumed.
    candidate: Option<[u8; 32]>,
    rekeys: Vec<RekeyAuthorization>,
    /// Interfaces §4.4: the RekeyStart challenges it issued and the signed starts it consumed.
    start_challenges: usize,
    starts: Vec<(RekeyStart, [u8; 64])>,
    /// The consumed authorization and its answer, returned again for the identical request.
    rekey_reply: Option<(RekeyAuthorization, Vec<u8>)>,
    /// The opening of the consumed authorization, and the natively committed ones the daughter
    /// serves on the bounded evidence reads (Extensions X12.1).
    rekey_opening: Option<RekeyOpening>,
    committed_rekeys: Vec<RekeyOpening>,
    /// The stamped carrier of the acknowledged handoff and the current Session the daughter
    /// attests for a live challenge once replaced.
    carrier: Option<[u8; sbc3::CARRIER_LEN]>,
    live: Option<Session>,
}

#[derive(Clone, Default)]
struct FakeHosting(Arc<Mutex<HostingState>>);

impl FakeHosting {
    fn state(&self) -> std::sync::MutexGuard<'_, HostingState> {
        self.0.lock().unwrap()
    }
    async fn silence(&self, endpoint: Origin, what: &'static str) {
        while self.state().silent == Some((endpoint, what)) {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }
    async fn answers(&self, placed: &Placed, path: &str) {
        let silent = self.state().unanswering.clone();
        if silent.is_some_and(|(p, at)| p == *placed && at == path) {
            std::future::pending().await
        }
    }
    fn holds(&self, order: &VerifiedOrder, placed: Placed) {
        let id = sbc3::rental_correlation(&release().network, &order.order, &SELLER_WALLET);
        self.state().resources.insert(id, placed);
    }
}

#[async_trait]
impl Hosting for FakeHosting {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        let state = self.state();
        if state.fault == Some("find_fails") {
            return Err("unavailable".into());
        }
        Ok(match state.resources.get(&rental.identity) {
            Some(placed) => Found::Placed(Box::new(placed.clone())),
            None if state.attempts.contains(&rental.identity) => match state.retired {
                _ if state.failed.is_some() => Found::Failed(state.failed.clone().unwrap()),
                true => Found::Retired,
                false => Found::Attempt,
            },
            None if state.earlier.contains(&rental.identity) => Found::Unresolved,
            None => Found::None,
        })
    }
    async fn provision(&self, rental: &Rental) -> Outcome {
        let closing = self.state().close_during_send.take();
        if let Some(market) = closing {
            market.event(closed(&rental.order.order));
            tokio::time::sleep(market.block_production() * 2).await;
        }
        let mut state = self.state();
        state.provisions += 1;
        let outcome = if state.outcomes.is_empty() {
            Outcome::Accepted
        } else {
            state.outcomes.remove(0)
        };
        if outcome != Outcome::Refused {
            match state.creates.clone() {
                Some(placed) => {
                    state.resources.insert(rental.identity, placed);
                }
                None => state.attempts.push(rental.identity),
            }
        }
        outcome
    }
    async fn co_sign(&self, _placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        use ed25519_dalek::Signer;
        if self.state().fault == Some("co_sign") {
            return None;
        }
        Some(
            SigningKey::from_bytes(&[ORDERING; 32])
                .sign(&assignment.sha256())
                .to_bytes(),
        )
    }
    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String> {
        let mut state = self.state();
        match state.fault {
            Some("clean_fails") => return Err("unavailable".into()),
            Some("clean_unconfirmed") => return Ok(false),
            // An attempt whose disposal the route has not confirmed.
            _ if placed.is_none() && !state.disposes => return Ok(false),
            _ => {}
        }
        state
            .attempts
            .retain(|identity| *identity != rental.identity);
        state.resources.remove(&rental.identity);
        state.cleaned.push(rental.order.order);
        Ok(true)
    }
    async fn connect(&self, _: &Rental, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        self.silence(*endpoint, "connection").await;
        let placed = self
            .state()
            .resources
            .values()
            .find(|p| p.endpoint == *endpoint)?
            .clone();
        self.answers(&placed, "connect").await;
        let spki = self.state().candidate.unwrap_or(SPKI);
        Some(Box::new(FakeDaughter {
            hosting: self.clone(),
            placed,
            boot: None,
            spki,
            openings: Vec::new(),
            open: true,
        }))
    }
}

/// One connection to the daughter of a resource.
struct FakeDaughter {
    hosting: FakeHosting,
    placed: Placed,
    boot: Option<Boot>,
    /// The key this connection holds.
    spki: [u8; 32],
    /// The Boot and Session openings this connection answered.
    openings: Vec<Vec<u8>>,
    open: bool,
}

fn boot(placed: &Placed) -> Boot {
    Boot {
        network: release().network,
        placement: placed.placement.clone(),
        daughter_release: RELEASE_ID,
        profile: profile(),
        tls_spki_sha256: SPKI,
        endpoint: placed.endpoint,
        nonce: [0x6e; 32],
        key: match placed.placement {
            Placement::Module { .. } => BootKey::MachineIdSha256([0; 32]),
            Placement::Vlek { .. } => BootKey::AssignmentPubkey(key(ORDERING)),
        },
    }
}

fn opening<T: Record>(record: &T, stage: u8, challenge: &[u8; 32]) -> Vec<u8> {
    let data = report_data(stage, challenge, &record.sha256());
    let mut o = Vec::new();
    let mut w = canon::obj(&mut o);
    canon::hex(w.key("challenge"), challenge);
    canon::array(w.key("collateral"), &[] as &[Vec<u8>], |o, c| {
        canon::hex(o, c)
    });
    canon::hex(w.key("evidence"), &data);
    record.encode(w.key("record"));
    w.end();
    o
}

#[async_trait]
impl Connection for FakeDaughter {
    fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }
    fn is_open(&self) -> bool {
        self.open
    }
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>> {
        self.hosting.silence(self.placed.endpoint, "answer").await;
        self.hosting.answers(&self.placed, path).await;
        let prepare = String::from_utf8_lossy(&body).contains(r#""purpose":"prepare""#);
        if prepare || String::from_utf8_lossy(&body).contains(r#""purpose":"delivery""#) {
            self.hosting.silence(self.placed.endpoint, "session").await;
        }
        let mut r = Reader::new(&body).ok()?;
        let mut o = r.obj().ok()?;
        let hosting = self.hosting.clone();
        let mut state = hosting.state();
        let allocation = match &self.placed.placement {
            Placement::Vlek { allocation_id, .. } => allocation_id.clone(),
            Placement::Module { order, .. } => order.to_le_bytes().to_vec(),
        };
        let attest = path == "/v1/sandbox/attest";
        let challenge: [u8; 32] = if attest {
            o.key("challenge").ok()?.hex().ok()?
        } else {
            [0; 32]
        };
        match path {
            "/v1/sandbox/attest" if !o.has("lease") => {
                if let Some((market, event)) = state.during_boot.take() {
                    market.event(event);
                }
                let mut boot = Boot {
                    tls_spki_sha256: self.spki,
                    ..boot(&self.placed)
                };
                if state.fault == Some("boot_endpoint") {
                    boot.endpoint = origin(8);
                }
                self.boot = Some(boot.clone());
                let stage = match state.fault {
                    Some("boot_stage") => STAGE_SESSION,
                    _ => STAGE_BOOT,
                };
                let answer = opening(&boot, stage, &challenge);
                self.openings.push(answer.clone());
                Some(answer)
            }
            "/v1/sandbox/attest" => {
                let assignment = state.assigned.get(&allocation)?.clone();
                let own = state.orders.iter().find(|o| o.order == assignment.lease);
                let order = own.cloned().unwrap_or_else(|| match state.inference {
                    true => inference_order(assignment.lease[0]),
                    false => order(assignment.lease[0]),
                });
                if order.terms.inference.is_some() && !prepare && !state.wallet_init {
                    return None;
                }
                let mut session = Session {
                    network: release().network,
                    lease: assignment.lease,
                    terms_sha256: order.terms_sha256,
                    seller_wallet: order.terms.seller_wallet,
                    parent_identity_sha256: [5; 32],
                    daughter_release: RELEASE_ID,
                    boot_sha256: if state.wrong_session {
                        [0; 32]
                    } else {
                        assignment.boot_sha256
                    },
                    assignment_sha256: assignment.sha256(),
                    profile: profile(),
                    observed_resources: profile(),
                    artifacts: artifacts(),
                    accounting_pubkey: key(3),
                    tls_spki_sha256: SPKI,
                    endpoint: [0x62; 66],
                    inference: order.terms.inference_policy_sha256().map(|policy| {
                        sandbox_records::SessionInference {
                            buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
                                wallet_id: crate::daughter_chain::session_wallet_id(
                                    &order.payer,
                                    &assignment.lease,
                                ),
                                operational_key: [0x62; 32],
                                generation: 1,
                            },
                            recovery_capsule_sha256: [2; 32],
                            inference_policy_sha256: policy,
                        }
                    }),
                };
                let mut stage = STAGE_SESSION;
                match state.fault {
                    Some("session_lost") => {
                        self.open = false;
                        return None;
                    }
                    Some("session_stage") => stage = STAGE_BOOT,
                    Some("session_release") => session.daughter_release = [0x72; 32],
                    Some("session_assignment") => session.assignment_sha256 = [0; 32],
                    Some("session_spki") => session.tls_spki_sha256 = [0; 32],
                    Some("session_artifacts") => session.artifacts.rootfs_sha256 = [0; 32],
                    Some("session_inference") => {
                        session.inference = Some(sandbox_records::SessionInference {
                            buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
                                wallet_id: [1; 32],
                                operational_key: [0x62; 32],
                                generation: 1,
                            },
                            recovery_capsule_sha256: [2; 32],
                            inference_policy_sha256: [3; 32],
                        })
                    }
                    _ => {}
                }
                if String::from_utf8_lossy(&body).contains(r#""purpose":"live""#) {
                    if let Some(live) = &state.live {
                        session = live.clone();
                    }
                    if state.fault == Some("live_unappraised") {
                        stage = STAGE_BOOT;
                    }
                }
                // Extensions X12: the candidate Session of the candidate Boot.
                if String::from_utf8_lossy(&body).contains(r#""purpose":"rekey""#) {
                    let boot = self.boot.as_ref()?;
                    session.boot_sha256 = boot.sha256();
                    session.tls_spki_sha256 = self.spki;
                }
                let answer = opening(&session, stage, &challenge);
                self.openings.push(answer.clone());
                Some(answer)
            }
            // Extensions X12.2: the pending delivery evidence handoff.
            "/v1/sandbox/assign" if o.has("certificate") => {
                let certificate = o
                    .key("certificate")
                    .ok()?
                    .hex::<{ sbc3::CERT_LEN }>()
                    .ok()?;
                let decision = Decision::decode(o.key("decision").ok()?).ok()?;
                let mut carrier = [0; sbc3::CARRIER_LEN];
                carrier[..sbc3::REGISTRATION_LEN].copy_from_slice(&decision.registration);
                carrier[sbc3::REGISTRATION_LEN + 8..].copy_from_slice(&certificate);
                state.carrier = Some(carrier);
                let delivery = Delivery::decode(o.key("delivery").ok()?).ok()?;
                let evidence = DeliveryEvidence::decode(o.key("evidence").ok()?).ok()?;
                o.end().ok()?;
                let mut ack = handoff_ack(&evidence.sha256(), &delivery.sha256());
                match state.fault {
                    Some("handoff") => ack[2] ^= 1,
                    Some("handoff_lost") => {
                        self.open = false;
                        return None;
                    }
                    _ => {}
                }
                state.handoffs.push((delivery, evidence, decision));
                state.handed.push(body.clone());
                Some(ack)
            }
            // Interfaces §4.4: the one-use RekeyStart challenge and the signed RekeyStart.
            "/v1/sandbox/assign" if o.has("previous_binding_sha256") => {
                state.start_challenges += 1;
                Some(format!("{{\"challenge\":\"{}\"}}", "91".repeat(32)).into_bytes())
            }
            "/v1/sandbox/assign" if String::from_utf8_lossy(&body).contains("\"rekey_start\"") => {
                let parent_signature: [u8; 64] = o.key("parent_signature").ok()?.hex().ok()?;
                let start = RekeyStart::decode(o.key("rekey_start").ok()?).ok()?;
                o.end().ok()?;
                state.starts.push((start, parent_signature));
                Some(b"{}".to_vec())
            }
            // Extensions X12.2: the rekey variant, consumed into a Rekey of the openings of this
            // connection signed by the original accounting key.
            "/v1/sandbox/assign" if o.has("parent_signature") => {
                let parent_signature: [u8; 64] = o.key("parent_signature").ok()?.hex().ok()?;
                let a = RekeyAuthorization::decode(o.key("rekey_authorization").ok()?).ok()?;
                o.end().ok()?;
                state.rekeys.push(a.clone());
                if let Some((consumed, reply)) = &state.rekey_reply {
                    return (*consumed == a).then(|| reply.clone());
                }
                let [.., boot, session] = &self.openings[..] else {
                    return None;
                };
                let evidence = RekeyEvidence {
                    boot: AttestationOpening::from_canonical(boot).ok()?,
                    session: AttestationOpening::from_canonical(session).ok()?,
                    authorization: a.clone(),
                    parent_signature,
                };
                let mut record = Rekey {
                    network: a.network,
                    lease: a.lease,
                    delivery_sha256: a.delivery_sha256,
                    previous_binding_sha256: a.previous_binding_sha256,
                    generation: a.generation,
                    boot_sha256: a.boot_sha256,
                    session_sha256: a.session_sha256,
                    evidence_sha256: evidence.sha256(),
                };
                match state.fault {
                    Some("rekey_evidence") => record.evidence_sha256[0] ^= 1,
                    Some("rekey_boot") => record.boot_sha256[0] ^= 1,
                    Some("rekey_generation") => record.generation += 1,
                    _ => {}
                }
                let signer = match state.fault {
                    Some("rekey_signature") => SigningKey::from_bytes(&[4; 32]),
                    _ => SigningKey::from_bytes(&[3; 32]),
                };
                let signature = ed25519_dalek::Signer::sign(&signer, &record.sha256()).to_bytes();
                state.rekey_opening = Some(RekeyOpening {
                    record,
                    signature,
                    evidence,
                });
                let mut out = Vec::new();
                let mut w = canon::obj(&mut out);
                record.encode(w.key("record"));
                canon::hex(w.key("signature"), &signature);
                w.end();
                state.rekey_reply = Some((a, out.clone()));
                (state.fault != Some("rekey_lost")).then_some(out)
            }
            // Extensions X12.1: the bounded evidence reads of the committed lineage.
            "/v1/sandbox/session" if o.has("generation") => {
                let generation = o.key("generation").ok()?.u64().ok()?;
                let opening = o.key("opening").ok()?.string().ok()?;
                let (_, evidence, _) = state.handoffs.last()?;
                match (opening.as_str(), generation) {
                    ("delivery", 0) => {
                        let mut evidence = evidence.clone();
                        if state.fault == Some("evidence") {
                            evidence.parent_signature[0] ^= 1;
                        }
                        Some(evidence.to_canonical())
                    }
                    ("rekey", g) => {
                        let mut opening = state.committed_rekeys.get(g as usize - 1)?.clone();
                        if state.fault == Some("stale_rekey") {
                            opening.record.previous_binding_sha256 = [0x33; 32];
                        }
                        Some(opening.to_canonical())
                    }
                    _ => None,
                }
            }
            // Extensions X12.1: the first session response of the committed delivery.
            "/v1/sandbox/session" => {
                let scope = Scope::from_canonical(&body).ok()?;
                let (mut delivery, _, _) = state.handoffs.last()?.clone();
                if state.fault == Some("foreign_delivery") {
                    delivery.attestation_challenge = [0x34; 32];
                }
                let binding = state
                    .committed_rekeys
                    .last()
                    .map_or(delivery.sha256(), |r| r.record.sha256());
                let access = sandbox_records::Access {
                    network: release().network,
                    lease: scope.lease,
                    request_sha256: scope.sha256(),
                    tls_spki_sha256: self.spki,
                    challenge: [0x35; 32],
                };
                let mut out = Vec::new();
                let mut w = canon::obj(&mut out);
                access.encode(w.key("access"));
                canon::hex(w.key("certificate"), &state.carrier?);
                canon::hex(w.key("current_binding_sha256"), &binding);
                canon::dec(
                    w.key("current_generation"),
                    state.committed_rekeys.len() as u64,
                );
                delivery.encode(w.key("delivery"));
                canon::hex(w.key("evidence_sha256"), &delivery.evidence_sha256);
                canon::hex(
                    w.key("live_sha256"),
                    &sandbox_records::crypto::sha256(self.openings.last()?),
                );
                w.end();
                Some(out)
            }
            "/v1/sandbox/assign" if !o.has("assignment") => {
                if state.assigned.contains_key(&allocation) {
                    return None;
                }
                state.assign_challenges += 1;
                let challenge = [state.assign_challenges; 32];
                state
                    .pending
                    .insert(allocation.clone(), (challenge, self.boot.clone()?));
                if state.fault == Some("assign_challenge") {
                    return Some(br#"{"challenge":"44"}"#.to_vec());
                }
                Some(format!("{{\"challenge\":\"{}\"}}", hex::encode(challenge)).into_bytes())
            }
            "/v1/sandbox/assign" => {
                state.submissions.push(body.clone());
                let assignment = Assignment::decode(o.key("assignment").ok()?).ok()?;
                let _: [u8; 64] = o.key("assignment_signature").ok()?.hex().ok()?;
                let addresses = o.key("parent_addresses").ok()?;
                let addresses = addresses.array(Reader::string).ok()?;
                let _: [u8; 64] = o.key("parent_signature").ok()?.hex().ok()?;
                let salt = o.key("salt").ok()?.hex().ok()?;
                o.end().ok()?;
                if state.assigned.get(&allocation) == Some(&assignment) {
                    return Some(b"{}".to_vec());
                }
                if matches!(state.fault, Some("before_body" | "partial_body")) {
                    self.open = false;
                    return None;
                }
                let (issued, boot) = state.pending.get(&allocation)?;
                if state.assigned.contains_key(&allocation)
                    || assignment.challenge != *issued
                    || assignment.boot_sha256 != boot.sha256()
                    || assignment.allocation != boot.placement.sha256()
                {
                    return None;
                }
                state.assigned.insert(allocation, assignment);
                state.parent_addresses.push((addresses, salt));
                if state.fault == Some("reply_lost") {
                    self.open = false;
                    return None;
                }
                if state.fault == Some("submit") {
                    return Some(br#"{"assigned":true}"#.to_vec());
                }
                Some(b"{}".to_vec())
            }
            _ => None,
        }
    }
}

/// The appraisal of the shared core is tested on its own; here evidence is the REPORT_DATA.
struct FakeAppraiser;

impl Appraiser for FakeAppraiser {
    fn appraise(
        &self,
        evidence: &[u8],
        _collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        (evidence == report_data).then(|| Daughter {
            release: RELEASE_ID,
            csp_id: Some(CSP.to_vec()),
            hw_identity: [0; 32],
            collateral_expires_at: u64::MAX,
        })
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        Some(AppraisalView {
            decision_block: *decision_block,
            policies: vec![sandbox_records::PolicyOpening {
                verifier: [0x5a; 64],
                selection: Checkpoint {
                    block_id: [0x5b; 32],
                    transaction_id: [0x5c; 32],
                    event_index: 0,
                },
                selected_code_id: [0x5d; 32],
                code_hash: [0x5e; 32],
                policy_sha256: [0x5f; 32],
            }],
            admissions: Vec::new(),
        })
    }
    fn authority_until(&self, _parent: &[u8; 32], until: u64) -> Option<u64> {
        Some(until)
    }
}

#[async_trait]
impl Authorization for FakeAppraiser {
    async fn appraiser(&self) -> Arc<dyn Appraiser> {
        Arc::new(FakeAppraiser)
    }
}

struct Run {
    life: Lifecycle,
    market: FakeMarket,
    hosting: FakeHosting,
}

impl Run {
    fn new(market: FakeMarket, hosting: FakeHosting, config: SandboxConfigure) -> Self {
        let life = Lifecycle::new(inputs());
        market.configure(config);
        // The chain and miner survive, the seller memory is fresh. A restart with acknowledged
        // protected state uses restart_pending to load a fresh copy.
        Self {
            life,
            market: FakeMarket(market.0, Arc::default()),
            hosting,
        }
    }
    async fn steps(&mut self, n: usize) {
        for _ in 0..n {
            self.step(&FakeAppraiser).await;
        }
    }
    async fn step(&self, appraiser: &dyn Appraiser) {
        let (market, hosting) = (&self.market, &self.hosting);
        self.life.step(market, hosting, appraiser).await;
    }
    fn phase(&self, order: &A64) -> Phase {
        self.life
            .state()
            .work
            .get(order)
            .map_or(Phase::Done, |w| w.phase.clone())
    }
}

fn fresh(orders: &[VerifiedOrder]) -> (FakeMarket, FakeHosting) {
    let market = FakeMarket::default();
    market.state().orders = orders.to_vec();
    let hosting = FakeHosting::default();
    hosting.state().creates = Some(vlek(1));
    (market, hosting)
}

/// §§1-5: discover, reserve, provision, appraise the Boot, assign with both signatures, sign
/// LEASE_DELIVERED and send the W4 delivery; the delivered lease serves until the paid end, the
/// seller closes, cleans up and frees the slot. The run applies the service's committed
/// configuration and sends none itself.
#[tokio::test]
async fn a_verified_order_goes_through_every_lifecycle_step() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(run.life.config(), Some(config(true, 1)));
    assert_eq!(market.sends("sandbox.configure"), 0);
    for undelivered in [Phase::Read, Phase::Waiting, Phase::Stalled(vlek(1))] {
        let work = |phase| {
            let mut state = run.life.state();
            std::mem::replace(&mut state.work.get_mut(&a.order).unwrap().phase, phase)
        };
        let phase = work(undelivered);
        assert!(run.life.under_way());
        work(phase);
    }
    assert_eq!(run.phase(&a.order), Phase::Provision);
    assert_eq!(run.life.used(), 1);
    // M 3.1: from here to the delivery each step follows after one block.
    assert!(run.life.under_way());
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Ordered);
    assert_eq!(hosting.state().provisions, 1);
    assert!(run.life.under_way());
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Placed(vlek(1)));
    assert!(run.life.under_way());
    run.steps(1).await;
    assert!(matches!(
        run.phase(&a.order),
        Phase::Delivering { sent: None, .. }
    ));
    assert!(run.life.under_way());
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    run.steps(1).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
    let invoice = market.state().sent.last().cloned().unwrap();
    assert_eq!(
        (invoice.to, invoice.method.as_str()),
        (a.order, "sandbox.invoice")
    );
    // The carrier's Delivery trailer is the prepared opening, its H the certificate's digest.
    let Phase::Delivering { delivery, .. } = run.phase(&a.order) else {
        panic!()
    };
    let bytes = hex::decode(invoice.body["bytes"].as_str().unwrap()).unwrap();
    let carrier = sbc3::Carrier::parse(&bytes).unwrap();
    assert_eq!(carrier.delivery, Some(&delivery.to_canonical()[..]));
    assert_eq!(
        Certificate::parse(&carrier.certificate)
            .unwrap()
            .preimage
            .digest,
        delivery.sha256()
    );
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.event(delivered(&a.order, 3_700));
    run.steps(1).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    assert_eq!(market.sends("sandbox.close"), 0);
    assert!(!run.life.under_way());
    market.state().now = 3_700;
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.close"), 1);
    assert!(run.life.under_way());
    assert!(hosting.state().cleaned.is_empty());
    market.event(closed(&a.order));
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.phase(&a.order), Phase::Done);
    assert!(!run.life.under_way());
    assert_eq!(run.life.used(), 0);
    run.steps(3).await;
    assert!(run.life.state().work.is_empty());
    assert!(run.life.sent.lock().unwrap().is_empty());
    assert_eq!(run.life.stage(&a.order), None);
    assert_eq!(hosting.state().cleaned, [a.order]);
}

/// GOSH Sandbox §§1-5: two independent paid orders of one customer to the seller's one slot. The
/// second, created while the first is active, is discovered and waits for the slot; once the first
/// is closed and actually cleaned up, the second is provisioned, delivered, closed and released
/// the same way.
#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn a_second_order_is_served_after_the_first_released_its_slot() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Provision);
    market.state().orders.push(b.clone());
    serve(&mut run, &a.order, 1).await;
    // The pass that cleaned the first order up gave its slot to the second.
    assert_eq!(run.phase(&b.order), Phase::Provision);
    assert_eq!(run.life.used(), 1);
    hosting.state().creates = Some(vlek(2));
    serve(&mut run, &b.order, 2).await;
    assert_eq!(hosting.state().cleaned, [a.order, b.order]);
    assert_eq!(run.life.used(), 0);
}

/// Test builds: the deployment module moves its one shared server on during the paid interval, so
/// with one slot the next order reaches the module as soon as the first is delivered, also after a
/// restart; a third order waits until the second is delivered.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn the_next_order_reaches_the_module_during_a_paid_rental() {
    for restart in [false, true] {
        let [a, b, c] = [0x44, 0x45, 0x46].map(order);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().creates = Some(module());
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(1).await;
        market.state().orders.extend([b.clone(), c.clone()]);
        run.steps(6).await;
        assert_eq!(hosting.state().provisions, 1);
        assert_eq!(run.phase(&b.order), Phase::Waiting);
        market.event(delivered(&a.order, 360_000));
        if restart {
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        // The module has the order of `b` and has not delivered yet.
        hosting.state().creates = None;
        run.steps(4).await;
        assert_eq!(hosting.state().provisions, 2, "restart={restart}");
        assert!(matches!(run.phase(&a.order), Phase::Active { .. }));
        assert_eq!(run.phase(&b.order), Phase::Ordered);
        assert_eq!(run.phase(&c.order), Phase::Waiting);
        assert_eq!(market.sends("sandbox.close"), 0);
        assert!(hosting.state().cleaned.is_empty());
    }
}

/// Test builds: the module may never confirm the cleanup of a closed rental; with one slot the
/// next order is still sold, also after a restart, and the cleanup stays due.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn an_unconfirmed_cleanup_does_not_stop_the_sale() {
    for restart in [false, true] {
        let [a, b] = [0x44, 0x45].map(order);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().creates = Some(module());
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(7).await;
        market.event(delivered(&a.order, 3_700));
        run.steps(1).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
        hosting.state().fault = Some("clean_unconfirmed");
        market.event(closed(&a.order));
        run.steps(1).await;
        market.state().orders.push(b.clone());
        if restart {
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        // The module has the order of `b` and has not delivered yet.
        hosting.state().creates = None;
        run.steps(4).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Cleanup));
        assert_eq!(hosting.state().provisions, 2, "restart={restart}");
        assert_eq!(run.phase(&b.order), Phase::Ordered);
    }
}

/// Test builds: an undelivered order that its buyer never closes, one without an answer of the
/// module and one whose assignment a restart cut off from its invoice, holds the one slot for 30
/// minutes from its reservation, or from its creation after a restart; then the next order is
/// bought. A late answer of the freed order buys nothing again and is invoiced once.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn an_undelivered_order_holds_the_slot_for_one_interval() {
    for (assigned, restart) in [(false, false), (false, true), (true, true)] {
        let [a, b, c] = [0x44, 0x45, 0x46].map(order);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        // The time of the order's own creation event.
        market.state().now = 2_000;
        if !assigned {
            hosting.state().creates = None;
        }
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(4).await;
        let delivering = matches!(run.phase(&a.order), Phase::Delivering { sent: None, .. });
        assert_eq!(delivering, assigned, "{:?}", run.phase(&a.order));
        hosting.state().creates = None;
        market.state().orders.extend([b.clone(), c.clone()]);
        if restart {
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        for (now, provisions) in [(3_799, 1), (3_800, 2), (5_599, 2), (5_600, 3)] {
            market.state().now = now;
            run.steps(4).await;
            let bought = hosting.state().provisions;
            assert_eq!(bought, provisions, "at {now}, {assigned} {restart}");
        }
        if !assigned {
            hosting.holds(&a, vlek(1));
        }
        for _ in 0..2 {
            run.steps(6).await;
            assert_eq!(hosting.state().provisions, 3);
            assert_eq!(market.sends("sandbox.invoice"), usize::from(!assigned));
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        market.event(delivered(&a.order, 9_200));
        run.steps(6).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
        assert_eq!(hosting.state().provisions, 3);
        assert_eq!(market.sends("sandbox.invoice"), usize::from(!assigned));
        // The seller never cancels the order of its customer.
        assert_eq!(market.sends("sandbox.close"), 0);
    }
}

/// One provisioned rental from its reserved slot to the release of that slot: provisioned,
/// delivered with its invoice (the `n`th), active until its paid end, closed and cleaned up; the
/// other discovered order waits for the slot meanwhile and takes it in the same pass.
#[cfg(not(feature = "test-certificates"))]
async fn serve(run: &mut Run, order: &A64, n: usize) {
    let others: Vec<A64> = run
        .life
        .state()
        .work
        .keys()
        .filter(|o| *o != order)
        .copied()
        .collect();
    run.steps(6).await;
    assert_eq!(run.market.sends("sandbox.invoice"), n);
    for other in &others {
        assert!(matches!(run.phase(other), Phase::Waiting | Phase::Done));
    }
    let ends_at = run.market.state().now + 3_600;
    run.market.event(delivered(order, ends_at));
    run.steps(1).await;
    assert_eq!(run.life.stage(order), Some(Stage::Active));
    run.market.state().now = ends_at;
    run.steps(2).await;
    assert_eq!(run.market.sends("sandbox.close"), n);
    run.market.event(closed(order));
    run.steps(1).await;
    assert_eq!(run.hosting.state().cleaned.len(), n);
    assert_eq!(run.phase(order), Phase::Done);
}

/// GOSH Sandbox §5 "Customer BYOP", Interfaces §2, §4.2: a BYOP Assignment signs the hash of the
/// parent's address inventory and of a fresh salt, which go to the Sandbox with it, and other
/// Terms have no address; without an inventory a BYOP order takes no slot and is never
/// provisioned.
#[tokio::test]
async fn a_byop_assignment_carries_the_parent_addresses() {
    let mut byop = order(0x45);
    byop.terms.byop = true;
    byop.terms_sha256 = byop.terms.sha256();
    let (market, hosting) = fresh(std::slice::from_ref(&byop));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert_eq!(run.phase(&byop.order), Phase::Waiting);
    assert_eq!(run.life.used(), 0);
    assert_eq!(hosting.state().provisions, 0);
    let addresses: Vec<String> = vec!["198.51.100.7".into(), "2001:db8::7".into()];
    let mut salts = Vec::new();
    for (o, expected) in [(byop, addresses.clone()), (order(0x44), Vec::new())] {
        let (market, hosting) = fresh(std::slice::from_ref(&o));
        let life = Lifecycle::new(Inputs {
            parent_addresses: addresses.clone(),
            ..inputs()
        });
        market.configure(config(true, 1));
        let mut run = Run {
            life,
            market: market.clone(),
            hosting: hosting.clone(),
        };
        run.steps(4).await;
        assert_eq!(market.state().signed, ["ASSIGNMENT"]);
        let assigned: Vec<Assignment> = hosting.state().assigned.values().cloned().collect();
        assert_eq!(assigned.len(), 1);
        assert_eq!(assigned[0].lease, o.order);
        let submitted = hosting.state().parent_addresses.clone();
        assert_eq!(submitted.len(), 1);
        let (list, salt) = &submitted[0];
        assert_eq!(*list, expected);
        let hash = sandbox_records::parent_addresses_sha256(list, salt);
        assert_eq!(assigned[0].parent_addresses_sha256, hash);
        salts.push(*salt);
    }
    assert_ne!(salts[0], salts[1]);
}

/// Extensions X12, X12.2, Security Protocol S4: the evidence carries both historical appraisal
/// views, the Session's of the Decision's block; the parent hands the evidence with the pending
/// certificate to the daughter on the assigning connection and sends the W4 invoice only after
/// the exact digest acknowledgement.
#[tokio::test]
async fn the_original_evidence_is_handed_off_before_the_w4_invoice() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    let Phase::Delivering {
        delivery,
        evidence,
        decision,
        ..
    } = run.phase(&a.order)
    else {
        panic!("{:?}", run.phase(&a.order))
    };
    assert_eq!(evidence.session_view.decision_block, decision.0);
    assert_eq!(evidence.boot_view.policies.len(), 1);
    hosting.state().fault = Some("handoff");
    run.steps(1).await;
    assert_eq!(
        market.sends("sandbox.invoice"),
        0,
        "no W4 without the acknowledgement"
    );
    hosting.state().fault = None;
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    let handoffs = hosting.state().handoffs.clone();
    assert_eq!(handoffs.len(), 2);
    let (handed, handed_evidence, handed_decision) = handoffs.last().cloned().unwrap();
    assert_eq!(handed, *delivery);
    assert_eq!(handed_evidence, *evidence);
    assert_eq!(handed_decision.block_id, decision.0);
    assert_eq!(handed_decision.checkpoint_time, decision.1);

    // Security Protocol S4: after the certificate the service keeps the evidence and the verdict
    // that each request of it named.
    let requests = market.state().delivered.clone();
    assert_eq!(requests.len(), 2);
    let Phase::Delivering {
        delivery: kept,
        evidence: kept_evidence,
        decision: kept_decision,
        sent: Some(_),
        ..
    } = run.phase(&a.order)
    else {
        panic!("{:?}", run.phase(&a.order))
    };
    for (delivery, evidence, decision) in requests {
        assert_eq!((&*kept, &*kept_evidence), (&delivery, &evidence));
        let named = (decision.block_id, decision.checkpoint_time);
        assert_eq!(kept_decision, named);
    }
}

/// Extensions X12.2 "No private material in this upload": the exact bytes of the handoff that the
/// seller sends hold no seed of the seller, of its ordering wallet or of the miner, raw or in
/// hexadecimal digits; they hold what those keys signed.
#[tokio::test]
async fn the_handoff_holds_no_seed_of_the_parent() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    let handed = hosting.state().handed.clone();
    let [body] = &handed[..] else {
        panic!("{} handoffs", handed.len())
    };
    let text = String::from_utf8(body.clone()).unwrap().to_lowercase();
    for seed in [SELLER, ORDERING, MINER] {
        assert!(!body.windows(32).any(|w| w == [seed; 32]), "{seed:x}");
        assert!(!text.contains(&hex::encode([seed; 32])), "{seed:x}");
    }
    let evidence = hosting.state().handoffs[0].1.clone();
    assert!(sandbox_records::crypto::verify_strict(
        &key(ORDERING),
        &evidence.assignment.sha256(),
        &evidence.assignment_signature
    ));
    let certificate = text.split("\"certificate\":\"").nth(1).unwrap();
    let certificate = hex::decode(&certificate[..2 * sbc3::CERT_LEN]).unwrap();
    let certificate = Certificate::parse(&certificate).unwrap();
    assert!(certificate.verify(&key(MINER)));
}

/// Interfaces §4.2, X12.2: recover the same pending assignment before invoicing.
#[tokio::test]
async fn a_lost_handoff_connection_recovers_the_delivery() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert!(matches!(run.phase(&a.order), Phase::Delivering { .. }));
    hosting.state().fault = Some("handoff_lost");
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.invoice"), 0);
    hosting.state().fault = None;
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(hosting.state().assign_challenges, 1);
    assert_eq!(hosting.state().parent_addresses.len(), 1);
}

/// §§2-3: a funded order whose Terms select another seller is never provisioned by this one: no
/// slot, no hosting attempt, no assignment, signature or invoice; an order of this seller is.
#[tokio::test]
async fn an_order_of_another_seller_is_never_provisioned() {
    let mut other = order(0x43);
    other.terms.seller_wallet = OTHER_WALLET;
    other.terms_sha256 = other.terms.sha256();
    let (market, hosting) = fresh(std::slice::from_ref(&other));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(6).await;
    assert_eq!(run.life.used(), 0);
    assert!(run.life.stage(&other.order).is_none());
    assert_eq!(hosting.state().provisions, 0);
    assert!(hosting.state().assigned.is_empty());
    assert!(market.state().signed.is_empty());
    assert_eq!(market.sends("sandbox.invoice"), 0);
    let mine = order(0x44);
    market.state().orders.push(mine.clone());
    run.steps(1).await;
    assert_eq!(run.phase(&mine.order), Phase::Provision);
    assert_eq!(run.life.used(), 1);
}

/// GOSH Sandbox §§1-2: three orders of two customers select two sellers. Both sellers read the same
/// orders at the same time; each one buys, signs and invoices only for an order that selects it.
/// The money of an order is its own: a customer's order without money waits alone, before the other
/// customer's order at that seller and beside his own at the other seller, and is served once paid.
#[tokio::test]
async fn two_sellers_serve_their_own_orders_and_each_order_has_its_own_money() {
    let selected = |seed, customer, seller| {
        let mut order = order(seed);
        order.terms.customer_pubkey = key(customer);
        order.terms.seller_wallet = seller;
        order.terms_sha256 = order.terms.sha256();
        order
    };
    let unpaid = selected(0x43, 1, SELLER_WALLET);
    let paid = selected(0x44, 0x5c, SELLER_WALLET);
    let elsewhere = selected(0x45, 1, OTHER_WALLET);
    let all = [unpaid.clone(), paid.clone(), elsewhere.clone()];
    let [mut first, mut second] = [SELLER_WALLET, OTHER_WALLET].map(|seller| {
        let (market, hosting) = fresh(&all);
        market.state().poor = vec![unpaid.order];
        market.state().seller = Some(seller);
        hosting.state().orders = all.to_vec();
        let mut run = Run::new(market, hosting, config(true, 2));
        run.life = Lifecycle::new(Inputs {
            seller_wallet: seller,
            ..inputs()
        });
        run
    });
    second.hosting.state().creates = Some(vlek(2));
    for _ in 0..6 {
        first.steps(1).await;
        second.steps(1).await;
    }
    // Each invoice carries the Delivery of its own order, seller and paid terms.
    let served = |run: &Run, orders: &[&VerifiedOrder]| {
        let seller = run.market.seller();
        let market = run.market.state();
        let sent = |method: &str| -> Vec<A64> {
            let calls = market.sent.iter().filter(|c| c.method == method);
            calls.map(|c| c.to).collect()
        };
        let named: Vec<_> = market
            .delivered
            .iter()
            .map(|(d, _, _)| {
                let m = &d.manifest;
                (m.lease, m.seller_wallet, m.terms_sha256)
            })
            .collect();
        let wanted: Vec<_> = orders
            .iter()
            .map(|o| (o.order, seller, o.terms_sha256))
            .collect();
        assert_eq!(named, wanted);
        assert_eq!(
            sent("sandbox.invoice"),
            wanted.iter().map(|w| w.0).collect::<Vec<_>>()
        );
        assert_eq!(run.hosting.state().provisions, orders.len());
    };
    let seller = first.market.seller();
    assert_eq!(
        (seller, second.market.seller()),
        (SELLER_WALLET, OTHER_WALLET)
    );
    served(&first, &[&paid]);
    served(&second, &[&elsewhere]);
    assert_eq!(first.phase(&unpaid.order), Phase::Waiting);
    assert_eq!((first.life.used(), second.life.used()), (1, 1));
    assert!(first.life.stage(&elsewhere.order).is_none());
    assert!([&unpaid, &paid]
        .iter()
        .all(|o| second.life.stage(&o.order).is_none()));
    first.market.state().poor.clear();
    first.hosting.state().creates = Some(vlek(3));
    for _ in 0..6 {
        first.steps(1).await;
        second.steps(1).await;
    }
    served(&first, &[&paid, &unpaid]);
    served(&second, &[&elsewhere]);
}

/// §5: a close before delivery stops the rental in each phase; the Boot is never assigned
/// after a verified close and no delivery is signed.
#[tokio::test]
async fn a_close_before_delivery_stops_every_phase() {
    for steps in 1..=3 {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(steps).await;
        market.event(closed(&a.order));
        run.steps(3).await;
        assert_eq!(run.phase(&a.order), Phase::Done, "after {steps} steps");
        assert_eq!(run.life.used(), 0);
        assert_eq!(hosting.state().assigned.len(), 0);
        assert!(market.state().signed.is_empty());
        let provisioned = hosting.state().provisions == 1;
        assert_eq!(hosting.state().cleaned.len(), usize::from(provisioned));
    }
}

/// §§1-3: an unknown provisioning outcome never starts another create; while no resource shows,
/// the slot stays charged, even after close. An unknown delivery is never sent again.
#[tokio::test]
async fn an_unknown_outcome_never_starts_a_second_paid_action() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().creates = None;
    hosting.state().outcomes = vec![Outcome::Unknown];
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(6).await;
    assert_eq!(hosting.state().provisions, 1);
    assert_eq!(run.phase(&a.order), Phase::Ordered);
    market.event(closed(&a.order));
    run.steps(2).await;
    assert_eq!(run.life.used(), 1);
    // The attempt's resource shows later and is cleaned up.
    hosting.holds(&a, vlek(1));
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.life.used(), 0);

    let b = order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&b));
    market.next("sandbox.invoice", Outcome::Unknown);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(8).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(market.state().signed.len(), 2);
    // A delivery of unknown outcome that commits still wins.
    market.event(delivered(&b.order, 3_700));
    run.steps(1).await;
    assert_eq!(run.life.stage(&b.order), Some(Stage::Active));
}

/// §3, P19: a proven refusal is retried while the order is pending.
#[tokio::test]
async fn only_a_proven_refusal_is_retried() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().outcomes = vec![Outcome::Refused];
    market.next("sandbox.invoice", Outcome::Refused);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(8).await;
    assert_eq!(hosting.state().provisions, 2);
    assert_eq!(market.sends("sandbox.invoice"), 2);
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.invoice"), 2);
}

/// §1: a restart reconstructs the slots from the verified chain and the hosting state in
/// every phase: a pending order's resource is not created again, a delivered order is served and
/// closed, a closed order's resource is cleaned up, an order without a resource takes no slot,
/// and a daughter that already holds an assignment is never assigned again.
#[tokio::test]
async fn a_restart_reconstructs_every_phase() {
    let (pending, delivered_one, cancelled, gone, assigned) = (
        order(0x41),
        order(0x42),
        order(0x43),
        order(0x44),
        order(0x46),
    );
    let (market, hosting) = fresh(&[
        pending.clone(),
        delivered_one.clone(),
        cancelled.clone(),
        gone.clone(),
        assigned.clone(),
    ]);
    for (o, seed) in [
        (&pending, 1),
        (&delivered_one, 2),
        (&cancelled, 3),
        (&assigned, 6),
    ] {
        hosting.holds(o, vlek(seed));
    }
    hosting.state().assigned.insert(
        vec![6],
        Assignment {
            network: release().network,
            allocation: [0; 32],
            boot_sha256: [0; 32],
            lease: assigned.order,
            terms_sha256: assigned.terms_sha256,
            challenge: [0; 32],
            seller_wallet: SELLER_WALLET,
            parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
        },
    );
    market.event(delivered(&delivered_one.order, 3_700));
    market.event(closed(&cancelled.order));
    market.event(closed(&gone.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 5));
    run.steps(1).await;
    assert_eq!(run.life.stage(&delivered_one.order), Some(Stage::Active));
    assert_eq!(hosting.state().cleaned, [cancelled.order]);
    assert_eq!(run.phase(&gone.order), Phase::Done);
    assert_eq!(run.phase(&pending.order), Phase::Placed(vlek(1)));
    assert_eq!(hosting.state().provisions, 0);
    // The already assigned daughter gets no second assignment; nothing is delivered for it.
    run.steps(4).await;
    assert_eq!(run.phase(&assigned.order), Phase::Placed(vlek(6)));
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.state().now = 3_700;
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.close"), 1);
    assert_eq!(run.life.used(), 3);
}

/// §1: disable stops new slots; a delivered rental continues its paid interval. The running
/// seller applies each newly committed configuration of its service.
#[tokio::test]
async fn disable_stops_new_slots_only() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(5).await;
    market.event(delivered(&a.order, 3_700));
    market.configure(config(false, 2));
    market.state().orders.push(b.clone());
    run.steps(3).await;
    assert_eq!(run.life.config(), Some(config(false, 2)));
    assert_eq!(run.phase(&b.order), Phase::Waiting);
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    assert!(hosting.state().cleaned.is_empty());
    market.configure(config(true, 2));
    run.steps(1).await;
    assert_eq!(run.phase(&b.order), Phase::Provision);
    assert_eq!(market.sends("sandbox.configure"), 0);
}

/// §3: a Session that does not name the appraised Boot is not delivered; the rental holds
/// its assignment and waits for the order's outcome.
#[tokio::test]
async fn a_session_that_does_not_hold_is_not_delivered() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().wrong_session = true;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(6).await;
    assert_eq!(run.phase(&a.order), Phase::Stalled(vlek(1)));
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    assert_eq!(market.sends("sandbox.invoice"), 0);
}

/// §5: a module rental recorded by R7 receives `sandbox.release_daughter{operator,order}` from
/// the exact order before its ordering wallet deletes it.
#[tokio::test]
async fn a_recorded_module_rental_is_released_before_deletion() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.holds(&a, module());
    market.event(closed(&a.order));
    market.next("sandbox.release_daughter", Outcome::Refused);
    market.next("sandbox.release_daughter", Outcome::Unknown);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    assert!(hosting.state().cleaned.is_empty());
    // A definitive refusal permits a fresh send. Its unknown outcome keeps the slot charged.
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 2);
    assert!(hosting.state().cleaned.is_empty());
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 2);
    let call = market.state().sent.last().cloned().unwrap();
    let expected = sandbox::release_call(
        &a.order,
        &SandboxReleaseDaughter {
            operator: [0x0a; 32],
            order: 7,
        },
        STORAGE.attachment,
    );
    let parts = |c: &WalletCall| (c.to, c.method.clone(), c.body.clone(), c.value);
    assert_eq!(parts(&call), parts(&expected));
    let least = tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUNDING;
    assert_eq!(call.value, least + STORAGE.attachment);
    // Deletion waits for the exact order's committed release.
    run.steps(2).await;
    assert!(hosting.state().cleaned.is_empty());
    assert_eq!(market.sends("sandbox.release_daughter"), 2);
    market.event(release_requested(&a.order, [0x0a; 32], 6));
    run.steps(1).await;
    assert!(hosting.state().cleaned.is_empty());
    market.event(release_requested(&a.order, [0x0a; 32], 7));
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(market.sends("sandbox.release_daughter"), 2);
}

/// G6, P19: the order refused the fixed reserve of a release as too small: it does not go again.
#[tokio::test]
async fn a_release_that_was_too_small_is_not_repeated() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.holds(&a, module());
    market.event(closed(&a.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    let status = tee_market_api::status::NOT_COVERED;
    market.failed(&a.order, "sandbox.release_daughter", status);
    run.steps(5).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    assert!(hosting.state().cleaned.is_empty());
}

/// S8.4: one configured attachment for every started storage interval, plus recorded debt.
#[tokio::test]
async fn a_release_covers_each_storage_interval_and_recorded_debt() {
    let a = order(0x44);
    for (rent, periods) in [
        (Err("unreachable".into()), None),
        (Ok(None), None),
        (Ok(Some((0, 0))), None),
        (Ok(Some((100, 0))), Some(1)),
        (Ok(Some((499_999, 0))), Some(1)),
        (Ok(Some((500_000, 5))), Some(2)),
        (Ok(Some((500_001, 0))), Some(2)),
    ] {
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.holds(&a, module());
        market.event(closed(&a.order));
        let now = 2_000_000_000;
        market.state().now = now;
        let due = rent
            .as_ref()
            .ok()
            .and_then(|r| *r)
            .map_or(0, |(_, due)| due);
        market.state().rent = Some(rent.map(|rent: Option<(u64, u128)>| {
            rent.map(|(unpaid, due)| Rent {
                last_paid: if unpaid == 0 {
                    0
                } else {
                    (now - unpaid) as u32
                },
                due,
                ..Rent::default()
            })
        }));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(2).await;
        let sent = market.state().sent.clone();
        let mut values = sent
            .iter()
            .filter(|c| c.method == "sandbox.release_daughter")
            .map(|c| c.value);
        assert_eq!(
            values.next(),
            periods.map(|n: u128| sandbox::RELEASE_RESERVE + n * STORAGE.attachment + due)
        );
        assert!(hosting.state().cleaned.is_empty());
        if periods.is_none() {
            // The state is known again: the release goes out.
            market.state().rent = None;
            run.steps(1).await;
            assert_eq!(market.sends("sandbox.release_daughter"), 1);
        }
    }
}

/// G11, P19: a new release is permitted once the node resolves the original send as unconsumed.
#[tokio::test]
async fn a_module_release_repeats_only_after_its_original_native_refusal() {
    let order = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&order));
    hosting.holds(&order, module());
    market.event(closed(&order.order));
    market.next("sandbox.release_daughter", Outcome::Unknown);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(3).await;
    let original = market.nonce_of("sandbox.release_daughter");
    market.state().unconsumed.push(original + 1);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    assert!(hosting.state().cleaned.is_empty());
    market.state().unconsumed.push(original);
    market.state().orders_answer_releases = true;
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 2);
    assert_eq!(hosting.state().cleaned, [order.order]);
}

/// A module rental recorded by R7 (operator `0a..`, R2 order 7).
fn module() -> Placed {
    let checkpoint = Checkpoint {
        block_id: [1; 32],
        transaction_id: [2; 32],
        event_index: 0,
    };
    Placed {
        placement: Placement::Module {
            hosting_profile_sha256: [0x9d; 32],
            module_operator: [0x0a; 32],
            order: 7,
            ordering_wallet: [0x0b; 64],
            provider: 1,
        },
        endpoint: origin(9),
        lineage: Some(Lineage {
            certification: checkpoint,
            recording: checkpoint,
            machine: checkpoint,
            ordering_signer: key(0x41),
            answer_sha256: [0; 32],
            machine_id_sha256: [0; 32],
            boot_sha256: [0; 32],
            address: Vec::new(),
            hw_identity: [0; 32],
            current_hw_identity: [0; 32],
            current_nitro_epoch: 0,
            current_answer: checkpoint,
            original_nitro_epoch: 0,
            original_nitro_lt: 0,
            daughter_release: [0; 32],
            module_generation: 0,
            deployed_at: 0,
            ordered_at: 0,
        }),
    }
}

/// §2, step 4: "Recheck current PENDING before spending": a close committed during the Boot
/// exchange stops the rental before any assignment is signed.
#[tokio::test]
async fn a_close_during_the_boot_exchange_stops_the_assignment() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().during_boot = Some((market.clone(), closed(&a.order)));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert!(market.state().signed.is_empty());
    assert!(hosting.state().assigned.is_empty());
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.phase(&a.order), Phase::Done);
}

/// Interfaces §§4.1-4.2, GOSH Sandbox §3: a refused Boot, a malformed assign challenge, no
/// co-signature of the allocation authority and a refused or malformed parent signature each stop
/// the exchange before any assignment is submitted; it is tried again on a later pass.
#[tokio::test]
async fn an_exchange_refused_before_the_submission_assigns_nothing() {
    for (daughter, signer) in [
        (Some("boot_stage"), None),
        (Some("assign_challenge"), None),
        (Some("co_sign"), None),
        (None, Some("assignment")),
        (None, Some("garbled")),
    ] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().fault = daughter;
        market.state().sign_fault = signer;
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(5).await;
        let what = (daughter, signer);
        assert!(hosting.state().assigned.is_empty(), "{what:?}");
        assert!(market.state().signed.is_empty(), "{what:?}");
        assert_eq!(run.phase(&a.order), Phase::Placed(vlek(1)), "{what:?}");
    }
}

/// Interfaces §4.2, GOSH Sandbox §3: after the submission the daughter may hold the assignment;
/// an answer other than `{}`, a Session that does not hold or a Delivery the seller's own check refuses stalls the rental: no new assignment, no delivery.
#[tokio::test]
async fn an_exchange_that_fails_after_the_submission_stalls() {
    for fault in [
        "submit",
        "session_stage",
        "session_release",
        "session_assignment",
        "session_spki",
        "session_artifacts",
        "session_inference",
    ] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().fault = Some(fault);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(6).await;
        assert_eq!(run.phase(&a.order), Phase::Stalled(vlek(1)), "{fault}");
        assert_eq!(hosting.state().assigned.len(), 1, "{fault}");
        assert_eq!(market.state().signed, ["ASSIGNMENT"], "{fault}");
        assert_eq!(market.sends("sandbox.invoice"), 0, "{fault}");
    }
}

/// T §10.12, Interfaces §4.2: recover the signed body even if the answer never arrived.
#[tokio::test]
async fn restart_after_assignment() {
    check_assignment_restart(None, false).await;
}

#[tokio::test]
async fn restart_after_assignment_reply_loss() {
    for fault in ["before_body", "partial_body", "reply_lost"] {
        check_assignment_restart(Some(fault), false).await;
    }
}

#[tokio::test]
async fn restart_after_assignment_requires_the_original_signature() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().fault = Some("before_body");
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    restart_pending(&mut run);
    hosting.state().fault = None;
    for fault in ["assignment", "different_assignment"] {
        market.state().sign_fault = Some(fault);
        run.steps(6).await;
        assert_eq!(hosting.state().submissions.len(), 1);
        assert_eq!(market.sends("sandbox.invoice"), 0);
    }
    market.state().sign_fault = None;
    run.steps(6).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
}

#[tokio::test]
async fn restart_after_assignment_close() {
    check_assignment_restart(None, true).await;
}

fn restart_pending(run: &mut Run) {
    let snapshot = run
        .market
        .state()
        .protected
        .clone()
        .expect("pending assignment");
    let restored = Assignments::restore(&serde_json::json!({"assignments":snapshot})).unwrap();
    run.market.state().retained.clear();
    run.market = FakeMarket(run.market.0.clone(), Arc::new(restored));
    run.life = Lifecycle::new(inputs());
}

#[tokio::test]
async fn restart_after_assignment_wallet_funding() {
    let a = inference_order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().inference = true;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    assert_eq!(market.sends("receive"), 1);
    restart_pending(&mut run);
    run.steps(5).await;
    market.state().now += 12_000;
    run.steps(5).await;
    assert_eq!(market.sends("receive"), 1);
    market.state().wallet_inits.insert(
        wallet_key(&a.order),
        Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 2,
        },
    );
    hosting.state().wallet_init = true;
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(market.sends("receive"), 1);
}

#[tokio::test]
async fn restart_after_assignment_store_failure_blocks_submission() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    market.state().store_failed = true;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(7).await;
    assert!(hosting.state().submissions.is_empty());
    assert_eq!(market.sends("sandbox.invoice"), 0);
    market.state().store_failed = false;
    run.steps(5).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(hosting.state().assign_challenges, 1);
}

/// T §10.12, GOSH Sandbox §3: the key of a machine order outlives a restart, and the state drops it once
/// its rental has ended.
#[tokio::test]
async fn the_key_of_an_order_is_kept_until_its_rental_has_ended() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
    market.assignments().keep_key(&a.order, &key);
    let saved = market.assignments().keys_snapshot().unwrap();
    let restored = Assignments::restore(&serde_json::json!({ "order_keys": saved })).unwrap();
    assert_eq!(restored.order_keys(), std::slice::from_ref(&key));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.market.assignments().replace(restored);
    run.steps(5).await;
    market.event(delivered(&a.order, 3_700));
    run.steps(1).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    assert_eq!(run.market.assignments().order_keys(), [key]);
    market.event(closed(&a.order));
    run.steps(3).await;
    assert_eq!(run.phase(&a.order), Phase::Done);
    // The next pass drops it.
    run.steps(1).await;
    assert!(run.market.assignments().keys_snapshot().is_none());
}

async fn check_assignment_restart(fault: Option<&'static str>, ended: bool) {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().fault = fault;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert_eq!(hosting.state().submissions.len(), 1);
    assert_eq!(market.sends("sandbox.invoice"), 0);
    hosting.state().fault = None;
    if ended {
        market.event(closed(&a.order));
    }
    restart_pending(&mut run);
    run.steps(6).await;
    assert_eq!(market.sends("sandbox.invoice"), usize::from(!ended));
    if !ended {
        assert!(market.state().protected.is_some());
        market.event(delivered(&a.order, 3700));
        run.steps(1).await;
    }
    assert!(market.state().protected.is_none());
    let state = hosting.state();
    assert_eq!(state.assign_challenges, 1);
    assert_eq!(state.submissions.len(), if ended { 1 } else { 2 });
    assert!(state
        .submissions
        .iter()
        .all(|body| body == &state.submissions[0]));
    assert_eq!(
        market
            .state()
            .signed
            .iter()
            .filter(|s| *s == "ASSIGNMENT")
            .count(),
        if ended { 1 } else { 2 }
    );
}

#[tokio::test]
async fn a_lost_session_connection_reuses_the_assignment() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().fault = Some("session_lost");
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    assert_eq!(market.sends("sandbox.invoice"), 0);
    hosting.state().fault = None;
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(hosting.state().assign_challenges, 1);
}

/// GOSH Sandbox §4: no invoice without the measured parent's LEASE_DELIVERED certificate of
/// exactly this Delivery.
#[tokio::test]
async fn no_invoice_without_a_certificate_of_the_delivery() {
    for fault in ["delivered", "unbound"] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        market.state().sign_fault = Some(fault);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(7).await;
        assert_eq!(market.sends("sandbox.invoice"), 0, "{fault}");
    }
}

/// GOSH Sandbox §5 and EP-02: the delivering seller's close is sent again only after a proven
/// refusal.
#[tokio::test]
async fn the_sellers_close_is_resent_only_after_a_refusal() {
    for (first, sends) in [(Outcome::Unknown, 1), (Outcome::Refused, 2)] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        market.next("sandbox.close", first);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(5).await;
        market.event(delivered(&a.order, 3_700));
        run.steps(1).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
        market.state().now = 3_700;
        run.steps(3).await;
        assert_eq!(market.sends("sandbox.close"), sends, "{first:?}");
    }
}

/// §5, W1, P19: from the start of the program to the end of the rental, any read or call can stay
/// without an answer, alone or for a long time. The seller closes the order once, and once more
/// only when its wallet passed over the first close; the rental ends with its order's event.
#[tokio::test]
async fn a_close_at_the_paid_end_survives_each_unanswered_request_and_an_outage() {
    for (length, ran) in [(1, true), (1, false), (60, true), (60, false)] {
        let mut lost_closes = 0;
        for k in 0.. {
            let case = format!("{k}+{length} {ran}");
            let a = order(0x44);
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            hosting.holds(&a, vlek(1));
            market.event(delivered(&a.order, 3_700));
            market.state().now = 3_700;
            market.state().unanswered = k..k + length;
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            run.steps(length + 10).await;
            let closes = || nonces_of(&market, &a.order, "sandbox.close");
            let first = closes();
            assert_eq!(first.len(), 1, "{case}");
            assert!(hosting.state().cleaned.is_empty(), "{case}");
            assert_eq!(run.life.used(), 1, "{case}");
            // The wallet ran the close, or a later call without it.
            let lost = market.state().unknown == first;
            lost_closes += usize::from(lost);
            market.state().executed.push(first[0] + u64::from(!ran));
            run.steps(length + 4).await;
            let sends = if lost && !ran { 2 } else { 1 };
            assert_eq!(closes().len(), sends, "{case}");
            market.event(closed(&a.order));
            run.steps(length + 4).await;
            assert_eq!(run.phase(&a.order), Phase::Done, "{case}");
            assert_eq!(run.life.used(), 0, "{case}");
            assert_eq!(hosting.state().cleaned, [a.order], "{case}");
            assert_eq!(closes().len(), sends, "{case}");
            if market.state().requests <= k {
                break;
            }
        }
        assert!(lost_closes > 0, "{length} {ran}");
    }
}

/// A delivered order past its paid end, with `balance` SHELL and the storage state `rent`.
async fn ended(balance: Result<u128, String>, rent: Result<Option<Rent>, String>) -> (A64, Run) {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting, config(true, 1));
    run.steps(5).await;
    market.event(delivered(&a.order, 3_700));
    run.steps(1).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    let mut state = market.state();
    state.now = ENDED;
    state.balance = Some(balance);
    state.rent = Some(rent);
    drop(state);
    (a.order, run)
}
const ENDED: u64 = 2_000_000_000;

/// The storage state of an order that was last paid `unpaid_s` before `ENDED`.
fn unpaid(unpaid_s: u64, due: u128, frozen: bool) -> Rent {
    Rent {
        last_paid: (ENDED - unpaid_s) as u32,
        due,
        bytes: 1_200,
        frozen,
    }
}

/// §5, M D5: an order that pays its own storage rent until the call's last block (AVM SDK
/// `runtime-limits.md`, "Storage rent") is closed without SHELL. For one that cannot, the seller
/// sends and pays nothing: at the paid end the slot is free, the module deletes its server itself,
/// the direct route removes its machine, and the next order is taken; the same after a restart. A
/// later payment of the rent and CLOSED change nothing.
#[tokio::test]
async fn a_rental_ends_at_its_paid_end_when_its_order_cannot_pay_for_the_close() {
    const UNPAID_S: u64 = 60;
    let rent = 1_200 * u128::from(UNPAID_S + 300);
    for (balance, due, frozen, pays) in [
        (0, 0, false, false),
        (rent - 1, 0, false, false),
        (rent, 7, false, false),
        (5, 7, true, false),
        (rent, 0, false, true),
        (1_100_000, 0, false, true),
        (990_000_000, 0, false, true),
        (999_999_999, 0, false, true),
        (1_000_000_000, 0, false, true),
        (u128::MAX, 7, false, true),
    ] {
        for (placed, restart) in [
            (module(), false),
            (module(), true),
            (vlek(1), false),
            (vlek(1), true),
        ] {
            let direct = placed == vlek(1);
            let case = format!("{balance} {due} {frozen} direct={direct} restart={restart}");
            let (a, b) = (order(0x44), order(0x45));
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            hosting.holds(&a, placed);
            market.event(delivered(&a.order, 3_700));
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            run.steps(1).await;
            assert_eq!(run.life.stage(&a.order), Some(Stage::Active), "{case}");
            market.state().now = ENDED;
            market.state().balance = Some(Ok(balance));
            market.state().rent = Some(Ok(Some(unpaid(UNPAID_S, due, frozen))));
            if restart {
                run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            }
            run.steps(3).await;
            let sent = market.state().sent.clone();
            if pays {
                let sent: Vec<_> = sent.iter().map(|c| (c.method.as_str(), c.value)).collect();
                assert_eq!(sent, [("sandbox.close", 0)], "{case}");
                assert_eq!(run.life.used(), 1, "{case}");
                continue;
            }
            assert!(sent.is_empty(), "{case}");
            assert_eq!(run.phase(&a.order), Phase::Done, "{case}");
            assert_eq!(run.life.used(), 0, "{case}");
            let cleaned = if direct { vec![a.order] } else { Vec::new() };
            assert_eq!(hosting.state().cleaned, cleaned, "{case}");
            // The next order is sold; someone pays the old one's rent and closes it.
            market.state().balance = None;
            market.state().rent = None;
            market.state().orders.push(b.clone());
            run.steps(2).await;
            assert_eq!(hosting.state().provisions, 1, "{case}");
            market.event(closed(&a.order));
            run.steps(1).await;
            assert_eq!(run.phase(&a.order), Phase::Done, "{case}");
            assert_eq!(
                run.life.stage(&b.order),
                Some(Stage::Provisioning),
                "{case}"
            );
            assert_eq!(run.life.used(), 1, "{case}");
            assert_eq!(hosting.state().cleaned, cleaned, "{case}");
            assert!(
                market.state().sent.iter().all(|c| c.to != a.order),
                "{case}"
            );
        }
    }
}

/// §5, M P13: with a guest clock an hour ahead, a rental whose order cannot pay runs on until a
/// block of the chain is at its paid end, and an unknown chain time decides nothing. The rent that
/// the order lacks is counted by the same time.
#[tokio::test]
async fn a_clock_ahead_of_the_chain_ends_no_paid_rental() {
    for placed in [module(), vlek(1)] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.holds(&a, placed.clone());
        market.event(delivered(&a.order, 3_700));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        let rent = Rent {
            last_paid: 2_700,
            bytes: 1_200,
            ..Rent::default()
        };
        market.state().balance = Some(Ok(1_200 * 1_300 - 1));
        market.state().rent = Some(Ok(Some(rent)));
        market.state().clock_ahead = 3_600;
        market.state().now = 3_700 + 3_599;
        run.steps(3).await;
        market.state().now = 3_700 + 3_600;
        market.state().chain_unknown = true;
        run.steps(3).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Active), "{placed:?}");
        assert_eq!(run.life.used(), 1);
        assert!(hosting.state().cleaned.is_empty());
        assert!(market.state().sent.is_empty());
        market.state().chain_unknown = false;
        // The order refuses a close before its paid end, so one that it can pay waits too.
        market.state().now -= 1;
        market.state().balance = Some(Ok(1_200 * 10_000));
        run.steps(3).await;
        assert!(market.state().sent.is_empty(), "{placed:?}");
        market.state().now += 1;
        // By the chain's time the order pays exactly its rent.
        market.state().balance = Some(Ok(1_200 * 1_300));
        run.steps(1).await;
        assert_eq!(market.sends("sandbox.close"), 1);
        market.failed(&a.order, "sandbox.close", 12);
        market.state().balance = Some(Ok(1_200 * 1_300 - 1));
        run.steps(2).await;
        assert_eq!((run.phase(&a.order), run.life.used()), (Phase::Done, 0));
        assert_eq!(market.sends("sandbox.close"), 1);
    }
}

/// §§1, 5: after a restart a delivered rental whose placement is not known yet runs on: it keeps
/// its slot, no release goes out and its machine stays. At its end, or once it is CLOSED, the
/// placement that the route then finds decides.
#[tokio::test]
async fn a_restart_during_the_paid_term_ends_no_rental_without_a_known_placement() {
    for placed in [module(), vlek(1)] {
        for (first, close) in [
            ("delivery", false),
            ("delivery", true),
            ("attempt", false),
            ("attempt", true),
            ("retired", false),
            ("nothing", false),
            ("cold", false),
            ("cold", true),
        ] {
            let case = format!("{:?} {first} {close}", placed.placement);
            let a = order(0x44);
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            let id = sbc3::rental_correlation(&release().network, &a.order, &SELLER_WALLET);
            if !matches!(first, "nothing" | "cold") {
                hosting.state().attempts.push(id);
            }
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            // What the new run reads before the delivery.
            if matches!(first, "attempt" | "nothing") {
                run.steps(1).await;
            }
            hosting.state().retired = first == "retired";
            hosting.state().disposes = first == "retired";
            market.event(delivered(&a.order, 3_700));
            let runs = |run: &Run| {
                assert_eq!(run.life.used(), 1, "{case}");
                assert_eq!(hosting.state().provisions, 0, "{case}");
                assert!(hosting.state().cleaned.is_empty(), "{case}");
                assert!(market.state().sent.is_empty(), "{case}");
            };
            run.steps(3).await;
            runs(&run);
            if close {
                if first == "cold" {
                    // The attempt becomes visible before closure, the placement only after.
                    hosting.state().attempts.push(id);
                }
                market.event(closed(&a.order));
                run.steps(2).await;
                assert_eq!(run.life.used(), 1, "{case}");
                hosting.holds(&a, placed.clone());
                run.steps(2).await;
                let direct = placed == vlek(1);
                let releases = market.sends("sandbox.release_daughter");
                assert_eq!(releases, usize::from(!direct), "{case}");
                assert_eq!(hosting.state().cleaned.len(), usize::from(direct), "{case}");
                continue;
            }
            // Its order cannot pay at the end; the unknown placement keeps the slot.
            market.state().now = ENDED;
            market.state().balance = Some(Ok(0));
            market.state().rent = Some(Ok(Some(unpaid(60, 0, false))));
            run.steps(3).await;
            runs(&run);
            market.state().now = 3_000;
            hosting.holds(&a, placed.clone());
            run.steps(3).await;
            runs(&run);
            assert_eq!(run.life.stage(&a.order), Some(Stage::Active), "{case}");
            market.state().now = ENDED;
            run.steps(3).await;
            assert_eq!((run.phase(&a.order), run.life.used()), (Phase::Done, 0));
            let cleaned = usize::from(placed == vlek(1));
            assert_eq!(hosting.state().cleaned.len(), cleaned, "{case}");
            assert!(market.state().sent.is_empty(), "{case}");
        }
    }
}

/// §5: a machine whose removal the direct route does not confirm keeps its slot, and the removal
/// goes on without a close.
#[tokio::test]
async fn an_unconfirmed_removal_after_the_paid_end_keeps_the_slot() {
    let (order, mut run) = ended(Ok(0), Ok(Some(unpaid(60, 0, false)))).await;
    run.hosting.state().fault = Some("clean_unconfirmed");
    run.steps(3).await;
    assert_eq!(run.life.stage(&order), Some(Stage::Cleanup));
    run.market.event(closed(&order));
    run.steps(1).await;
    assert_eq!(run.life.used(), 1);
    run.hosting.state().fault = None;
    run.steps(1).await;
    assert_eq!((run.phase(&order), run.life.used()), (Phase::Done, 0));
    assert_eq!(run.hosting.state().cleaned, [order]);
    assert_eq!(run.market.sends("sandbox.close"), 0);
}

/// §5: an unknown balance or storage state decides nothing: no close goes out and the slot stays
/// held until a pass knows it. An order that refuses the close is read again: once it cannot pay,
/// the rental is over.
#[tokio::test]
async fn a_close_waits_for_the_known_state_of_its_order() {
    let known = unpaid(60, 0, false);
    let no_time = Rent {
        last_paid: 0,
        ..known
    };
    let enough = 1_200 * 1_560;
    for (balance, state) in [
        (Err("unavailable".into()), Ok(Some(known))),
        (Ok(0), Err("unavailable".into())),
        (Ok(0), Ok(None)),
        (Ok(0), Ok(Some(no_time))),
    ] {
        let case = format!("{balance:?} {state:?}");
        let (order, mut run) = ended(balance, state).await;
        run.steps(3).await;
        assert_eq!(run.market.sends("sandbox.close"), 0, "{case}");
        assert_eq!(run.life.stage(&order), Some(Stage::Active), "{case}");
        run.market.state().balance = Some(Ok(enough));
        run.market.state().rent = Some(Ok(Some(known)));
        run.steps(3).await;
        assert_eq!(run.market.sends("sandbox.close"), 1, "{case}");
        assert_eq!(run.life.stage(&order), Some(Stage::Active), "{case}");
        for (n, status) in [(1, 56), (2, tee_market_api::status::NOT_COVERED)] {
            run.market.failed(&order, "sandbox.close", status);
            run.market.state().now += 100;
            run.steps(3).await;
            assert_eq!(run.market.sends("sandbox.close"), n, "{case} {status}");
            run.market.state().balance = Some(Ok(enough + n as u128));
            run.steps(3).await;
            assert_eq!(run.market.sends("sandbox.close"), n + 1, "{case} {status}");
        }
        run.market.event(closed(&order));
        run.steps(3).await;
        assert_eq!(run.market.sends("sandbox.close"), 3, "{case}");
        assert_eq!((run.phase(&order), run.life.used()), (Phase::Done, 0));
    }
}

/// §5, W1, P19: a close with an unknown outcome goes out again, once and without SHELL, only when
/// its wallet executed a later nonce and never its own; no time and no failed read does it.
#[tokio::test]
async fn a_close_that_its_wallet_passed_over_goes_out_anew() {
    for ran in [false, true] {
        let rent = unpaid(60, 0, false);
        let (order, mut run) = ended(Ok(u128::MAX), Ok(Some(rent))).await;
        let market = run.market.clone();
        market.next("sandbox.close", Outcome::Unknown);
        market.next("sandbox.close", Outcome::Unknown);
        run.steps(3).await;
        let lost = market.nonce_of("sandbox.close");
        market.state().now += 100_000;
        market.state().executed.push(lost - 1);
        run.steps(3).await;
        assert_eq!(market.sends("sandbox.close"), 1, "{ran}: an earlier nonce");
        market.state().executed_unknown = true;
        market.state().executed.push(lost + 1);
        if ran {
            market.state().executed.push(lost);
        }
        run.steps(3).await;
        assert_eq!(market.sends("sandbox.close"), 1, "{ran}: a failed read");
        market.state().executed_unknown = false;
        // The new close takes that nonce in this double, so its wallet runs it.
        run.steps(3).await;
        let sends = if ran { 1 } else { 2 };
        assert_eq!(market.sends("sandbox.close"), sends, "{ran}");
        let sent = market.state().sent.clone();
        let closes = sent.iter().filter(|c| c.method == "sandbox.close");
        let values: Vec<_> = closes.map(|c| c.value).collect();
        assert_eq!(values, [0, 0][..sends], "{ran}");
        market.event(closed(&order));
        run.steps(2).await;
        assert_eq!((run.phase(&order), run.life.used()), (Phase::Done, 0));
    }
}

/// W1, P13, P19: with a guest clock an hour ahead of the chain, a call whose answer was lost but
/// which its wallet ran is not sent again after a later call of the wallet; one that never ran is.
/// The read then begins after the call, and the proved answer ends the reads.
#[tokio::test]
async fn a_clock_ahead_of_the_chain_repeats_no_executed_call() {
    for method in [
        "receive",
        "sandbox.invoice",
        "sandbox.close",
        "sandbox.release_daughter",
    ] {
        for ran in [true, false] {
            let case = format!("{method} {ran}");
            let (market, mut run) = match method {
                "sandbox.close" => {
                    let paid = Rent {
                        last_paid: 1,
                        ..Rent::default()
                    };
                    let (_, run) = ended(Ok(tee_market_api::ACCOUNT_MINIMUM), Ok(Some(paid))).await;
                    (run.market.clone(), run)
                }
                _ => {
                    let inference = method == "receive";
                    let a = match inference {
                        true => inference_order(0x45),
                        false => order(0x45),
                    };
                    let (market, hosting) = fresh(std::slice::from_ref(&a));
                    hosting.state().inference = inference;
                    if method == "sandbox.release_daughter" {
                        hosting.holds(&a, module());
                        market.event(closed(&a.order));
                    }
                    let run = Run::new(market.clone(), hosting, config(true, 1));
                    (market, run)
                }
            };
            market.state().now += 10_000;
            market.state().clock_ahead = 3_600;
            market.next(method, Outcome::Unknown);
            market.next(method, Outcome::Unknown);
            run.steps(8).await;
            assert_eq!(market.sends(method), 1, "{case}");
            let nonce = market.nonce_of(method);
            // The new call takes the later nonce in this double, so its wallet runs it.
            market.state().executed.push(nonce + 1);
            if ran {
                market.state().executed.push(nonce);
            }
            let reads = market.state().begins.len();
            run.steps(4).await;
            let sends = if ran { 1 } else { 2 };
            assert_eq!(market.sends(method), sends, "{case}");
            let begins = market.state().begins.clone();
            assert!(begins.iter().all(|at| *at == 3_300), "{case}: {begins:?}");
            if ran {
                assert_eq!(begins.len(), reads + 1, "{case}: proved once");
            }
        }
    }
}

/// W1, P19: the read of the wallet's nonces begins at the call, so it does not grow with the rental.
#[tokio::test]
async fn the_read_that_proves_a_lost_close_does_not_grow_with_the_rental() {
    for rental in [1_800, 18_000, 30 * 86_400] {
        let paid = Rent {
            last_paid: 1,
            ..Rent::default()
        };
        let (_, mut run) = ended(Ok(tee_market_api::ACCOUNT_MINIMUM), Ok(Some(paid))).await;
        let market = run.market.clone();
        market.state().now = EVENT_TIME + rental;
        market.next("sandbox.close", Outcome::Unknown);
        run.steps(4).await;
        assert_eq!(market.sends("sandbox.close"), 1, "{rental}");
        assert_eq!(market.state().covered, [300; 3], "{rental}");
    }
}

/// The nonces of the calls of `method` sent to `to`.
fn nonces_of(market: &FakeMarket, to: &A64, method: &str) -> Vec<u64> {
    let sent = market.state().sent.clone();
    let calls = (1..).zip(&sent);
    let own = calls.filter(|(_, c)| c.to == *to && c.method == method);
    own.map(|(nonce, _)| nonce).collect()
}

/// W1, P19: each order's close is judged by its own nonce, not by that of another order's close.
#[tokio::test]
async fn a_lost_close_is_told_from_the_close_of_another_order() {
    for lost in [0, 1] {
        let orders = [order(0x44), order(0x45)];
        let (market, hosting) = fresh(&orders);
        let mut run = Run::new(market.clone(), hosting, config(true, 2));
        run.steps(5).await;
        for a in &orders {
            market.event(delivered(&a.order, 3_700));
        }
        for _ in 0..3 {
            market.next("sandbox.close", Outcome::Unknown);
        }
        market.state().now = 3_700;
        run.steps(2).await;
        let closes = |a: &VerifiedOrder| nonces_of(&market, &a.order, "sandbox.close");
        let nonces = [closes(&orders[0]), closes(&orders[1])].concat();
        assert_eq!(nonces.len(), 2);
        // The wallet runs the other close and the one that goes out anew.
        let next = market.state().sent.len() as u64 + 1;
        market.state().executed = vec![nonces[1 - lost], next];
        run.steps(3).await;
        assert_eq!(closes(&orders[lost]), [nonces[lost], next], "{lost}");
        assert_eq!(closes(&orders[1 - lost]), [nonces[1 - lost]], "{lost}");
    }
}

/// §§3, 5, W1, P19: a release and an invoice with an unknown outcome go out again, once and as they
/// were, only when their wallet executed a later nonce and never theirs; an invoice only while its
/// order is pending. An accepted one waits.
#[tokio::test]
async fn a_release_or_invoice_that_its_wallet_passed_over_goes_out_anew() {
    for method in ["sandbox.release_daughter", "sandbox.invoice"] {
        for (first, ran, over, sends) in [
            (Outcome::Unknown, false, None, 2),
            (Outcome::Unknown, true, None, 1),
            (Outcome::Accepted, false, None, 1),
            (Outcome::Unknown, false, Some(false), 1),
            (Outcome::Unknown, false, Some(true), 1),
        ] {
            let case = format!("{method} {first:?} {ran} {over:?}");
            let a = order(0x44);
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            let release = method == "sandbox.release_daughter";
            if release {
                if over.is_some() {
                    continue;
                }
                hosting.holds(&a, module());
                market.event(closed(&a.order));
            }
            market.next(method, first);
            market.next(method, Outcome::Unknown);
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            run.steps(8).await;
            let lost = market.nonce_of(method);
            market.state().executed.push(lost - 1);
            run.steps(3).await;
            assert_eq!(market.sends(method), 1, "{case}: an earlier nonce");
            market.state().executed_unknown = true;
            market.state().executed.push(lost + 1);
            if ran {
                market.state().executed.push(lost);
            }
            run.steps(3).await;
            assert_eq!(market.sends(method), 1, "{case}: a failed read");
            market.state().executed_unknown = false;
            match over {
                Some(true) => market.event(delivered(&a.order, ENDED)),
                Some(false) => market.event(closed(&a.order)),
                None => {}
            }
            // The new call takes that nonce in this double, so its wallet runs it.
            run.steps(3).await;
            assert_eq!(market.sends(method), sends, "{case}");
            let sent = market.state().sent.clone();
            let calls = sent.iter().filter(|c| c.method == method);
            let mut calls = calls.map(|c| (c.to, &c.body, c.value));
            let original = calls.next().unwrap();
            assert!(calls.all(|c| c == original), "{case}");
        }
    }
}

/// GOSH Sandbox §1: the slot stays charged until the hosting route confirms the cleanup.
#[tokio::test]
async fn the_slot_is_kept_until_the_cleanup_is_confirmed() {
    for fault in ["clean_fails", "clean_unconfirmed"] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(3).await;
        hosting.state().fault = Some(fault);
        market.event(closed(&a.order));
        run.steps(2).await;
        assert_eq!(run.life.used(), 1, "{fault}");
        assert_ne!(run.phase(&a.order), Phase::Done, "{fault}");
        hosting.state().fault = None;
        run.steps(1).await;
        assert_eq!(run.life.used(), 0, "{fault}");
    }
}

/// Security Protocol S8.3: a closed order whose attempt has no placement is still disposed of by
/// the hosting route, and its slot is freed once the route confirms the disposal.
#[tokio::test]
async fn a_closed_order_disposes_of_an_attempt_without_a_placement() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().creates = None;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(3).await;
    assert_eq!(run.phase(&a.order), Phase::Ordered);
    market.event(closed(&a.order));
    run.steps(3).await;
    assert_eq!(run.life.used(), 1);
    assert!(hosting.state().cleaned.is_empty());
    hosting.state().disposes = true;
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.life.used(), 0);
    assert_eq!(run.phase(&a.order), Phase::Done);
}

/// M D4, D5: an attempt of a retired daughter release, or one that failed permanently, is disposed
/// of while its order is still pending, also after a restart; its slot is held until the disposal is
/// confirmed and the order
/// is not provisioned again.
#[tokio::test]
async fn a_pending_attempt_without_a_delivery_to_come_is_disposed_of() {
    for (restart, failed) in [(false, false), (true, false), (false, true), (true, true)] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().creates = None;
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(3).await;
        assert_eq!(run.phase(&a.order), Phase::Ordered);
        hosting.state().disposes = true;
        run.steps(2).await;
        assert!(hosting.state().cleaned.is_empty());
        hosting.state().disposes = false;
        hosting.state().retired = !failed;
        hosting.state().failed = failed.then(|| "bad_secret".to_owned());
        if restart {
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        run.steps(2).await;
        assert_eq!((run.life.used(), run.phase(&a.order)), (1, Phase::Ordered));
        hosting.state().disposes = true;
        run.steps(3).await;
        assert_eq!(hosting.state().cleaned, [a.order]);
        assert_eq!((run.life.used(), run.phase(&a.order)), (0, Phase::Done));
        assert_eq!(hosting.state().provisions, 1);
        assert!(market.state().sent.is_empty());
    }
}

/// GOSH Sandbox §5: a failed read of the order's events changes nothing; the next read applies
/// them.
#[tokio::test]
async fn a_failed_order_read_leaves_the_order_unchanged() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    market.state().reads_fail = true;
    market.event(delivered(&a.order, 3_700));
    run.steps(2).await;
    assert_ne!(run.life.stage(&a.order), Some(Stage::Active));
    market.state().reads_fail = false;
    run.steps(1).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
}

/// GOSH Sandbox §1, Security Protocol (ServiceInit): without a committed configuration of the
/// seller's own service nothing is provisioned; another service's configuration does not apply.
#[tokio::test]
async fn only_the_own_services_committed_configuration_applies() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let other = sandbox::service_address(&release(), &key(0x62)).unwrap();
    market.configured_at(&other, config(true, 1));
    let mut run = Run {
        life: Lifecycle::new(inputs()),
        market: market.clone(),
        hosting: hosting.clone(),
    };
    run.steps(3).await;
    assert_eq!(run.life.config(), None);
    assert_eq!(run.phase(&a.order), Phase::Waiting);
    assert_eq!(hosting.state().provisions, 0);
    market.configure(config(true, 1));
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Provision);
    assert_eq!(market.sends("sandbox.configure"), 0);
}

/// §1 "disable stops new provisioning only", Security Protocol (ServiceInit) (review S5): a
/// reserved rental whose hosting purchase has not started does not start it after a disable;
/// its reservation is released and it waits for a configuration that admits it.
#[tokio::test]
async fn a_reserved_rental_does_not_provision_after_a_disable() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Provision);
    market.configure(config(false, 1));
    run.steps(2).await;
    assert_eq!(hosting.state().provisions, 0);
    assert_eq!(run.phase(&a.order), Phase::Waiting);
    assert_eq!(run.life.used(), 0);
    market.configure(config(true, 1));
    run.steps(2).await;
    assert_eq!(hosting.state().provisions, 1);
}

/// §2, step 3, M G6: an order whose current balance does not cover its rent and the outgoing
/// funding of both payments of its close, or is unknown, holds no slot and starts no purchase; it
/// is read again before the purchase.
#[tokio::test]
async fn an_order_that_does_not_hold_its_rent_gets_no_slot_and_no_server() {
    let a = order(0x44);
    let enough = sandbox::held(a.rent).unwrap();
    for withheld in [Ok(enough - 1), Ok(0), Err("unavailable".to_owned())] {
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        market.state().balance = Some(withheld.clone());
        run.steps(3).await;
        let held = (run.phase(&a.order), run.life.used());
        assert_eq!(held, (Phase::Waiting, 0), "{withheld:?}");
        market.state().balance = Some(Ok(enough));
        run.steps(1).await;
        assert_eq!(run.phase(&a.order), Phase::Provision);
        // Less money is left at the order before the purchase.
        market.state().balance = Some(withheld.clone());
        run.steps(1).await;
        let held = (run.phase(&a.order), run.life.used());
        assert_eq!(held, (Phase::Waiting, 0), "{withheld:?}");
        assert_eq!(hosting.state().provisions, 0);
        market.state().balance = Some(Ok(enough));
        run.steps(2).await;
        assert_eq!(hosting.state().provisions, 1);
        assert_eq!(run.phase(&a.order), Phase::Ordered);
    }
}

/// The fixed minimum and debt are unavailable for the seller payment.
#[tokio::test]
async fn the_order_covers_current_rent_and_minimum() {
    let a = order(0x44);
    let enough = sandbox::held(a.rent).unwrap();
    let now = 2_000_000_000;
    const BYTES: u32 = 1_200;
    for (unpaid_s, due) in [(0, 0), (0, 7), (60, 0), (700_000, 0), (900_000, 7)] {
        let missing = u128::from(BYTES) * u128::from(unpaid_s) + due;
        for (short, expected) in [(1, (Phase::Waiting, 0)), (0, (Phase::Provision, 1))] {
            let (market, hosting) = fresh(std::slice::from_ref(&a));
            {
                let mut state = market.state();
                state.now = now;
                state.rent = Some(Ok(Some(Rent {
                    last_paid: (now - unpaid_s) as u32,
                    due,
                    bytes: BYTES,
                    frozen: false,
                })));
                state.balance = Some(Ok(enough + missing - short));
            }
            let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
            for _ in 0..3 {
                run.steps(1).await;
                if run.phase(&a.order) == Phase::Provision {
                    break;
                }
            }
            let held = (run.phase(&a.order), run.life.used());
            assert_eq!(held, expected, "{unpaid_s} s, {due} due, {short} short");
        }
    }
}

/// §1, P19: after a restart a call of the earlier run can still order the server of an old order.
/// That order holds its own slot until then and starts nothing; the other slots serve new orders,
/// and the call's expiry gives its slot back.
#[tokio::test]
async fn an_earlier_call_of_one_order_holds_back_only_that_order() {
    for (slots, served) in [(2, 1), (1, 0)] {
        let (old, new) = (order(0x44), order(0x45));
        let (market, hosting) = fresh(&[old.clone(), new.clone()]);
        let identity = |o: &VerifiedOrder| {
            sbc3::rental_correlation(&release().network, &o.order, &SELLER_WALLET)
        };
        hosting.state().creates = None;
        hosting.state().earlier.push(identity(&old));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, slots));
        run.steps(4).await;
        assert_eq!(hosting.state().attempts, vec![identity(&new); served]);
        assert_eq!(run.phase(&old.order), Phase::Read);
        assert_eq!(run.life.used(), slots);
        // It never ran: the order is served like any other.
        hosting.state().earlier.clear();
        run.steps(4).await;
        let first = if served == 1 {
            [&new, &old]
        } else {
            [&old, &new]
        };
        let expected: Vec<_> = first
            .into_iter()
            .take(slots as usize)
            .map(identity)
            .collect();
        assert_eq!(hosting.state().attempts, expected);
        assert_eq!(run.life.used(), slots);
    }
}

/// §1 slots, "reconstruct on restart" (review S6): a restart that reserves a new rental before
/// it reconstructs an active one does not provision beyond the configured slots.
#[tokio::test]
async fn consolidated_a_cap_reduction_limits_unspent_reservations() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(&[a, b]);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(1).await;
    assert_eq!(run.life.used(), 2);
    market.configure(config(true, 1));
    run.steps(3).await;
    assert_eq!(hosting.state().provisions, 1);
    assert_eq!(run.life.used(), 1);
}

#[tokio::test]
async fn consolidated_a_failed_control_read_defers_unspent_provisioning() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(1).await;
    assert_eq!(run.phase(&a.order), Phase::Provision);
    market.state().configuration_unavailable = true;
    run.steps(2).await;
    assert_eq!(hosting.state().provisions, 0);
    market.state().configuration_unavailable = false;
    run.steps(2).await;
    assert_eq!(hosting.state().provisions, 1);
}

#[tokio::test]
async fn consolidated_a_pending_hosted_rental_precedes_new_reservations() {
    let (a, b) = (order(0x44), order(0x45));
    for placed in [false, true] {
        let (market, hosting) = fresh(&[a.clone(), b.clone()]);
        if placed {
            hosting.holds(&b, vlek(3));
        } else {
            let id = sbc3::rental_correlation(&release().network, &b.order, &SELLER_WALLET);
            hosting.state().attempts.push(id);
        }
        let mut run = Run::new(market, hosting.clone(), config(true, 1));
        run.steps(3).await;
        assert_eq!(hosting.state().provisions, 0, "placed={placed}");
        assert_eq!(run.phase(&a.order), Phase::Waiting);
        assert_eq!(run.life.stage(&b.order), Some(Stage::Provisioning));
        assert_eq!(run.life.used(), 1);
    }
}

#[cfg(not(feature = "test-certificates"))]
#[tokio::test]
async fn a_restart_does_not_provision_beyond_the_slots() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(&[a.clone(), b.clone()]);
    hosting.holds(&b, module());
    market.event(delivered(&b.order, 3_700));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(3).await;
    assert!(matches!(run.phase(&b.order), Phase::Active { .. }));
    assert_eq!(hosting.state().provisions, 0);
    assert_eq!(run.phase(&a.order), Phase::Waiting);
    assert_eq!(run.life.used(), 1);
}

/// Security Protocol (ServiceInit): the newest committed `configured` row of the own service is
/// the configuration; when it is not a valid one, no older row stands in for it and nothing new
/// is provisioned until a valid one is committed. A running rental keeps running.
#[tokio::test]
async fn an_invalid_newest_configuration_stops_new_provisioning() {
    let (a, b) = (order(0x44), order(0x45));
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 2));
    run.steps(5).await;
    market.event(delivered(&a.order, 3_700));
    let service = sandbox::service_address(&release(), &key(0x61)).unwrap();
    let invalid = order_event(
        &service,
        sandbox::CONFIGURED,
        vec![field("enabled", "u64", "2"), field("slots", "u64", "2")],
    );
    market.state().configured.push(invalid);
    market.state().orders.push(b.clone());
    run.steps(3).await;
    assert_eq!(run.life.config(), None);
    assert_eq!(run.phase(&b.order), Phase::Waiting);
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    assert!(hosting.state().cleaned.is_empty());
    market.configure(config(true, 2));
    run.steps(1).await;
    assert_eq!(run.phase(&b.order), Phase::Provision);
}

/// §5 "Fee-paying caller supplies native reserve for cleanup": the release carries the reserve
/// the order debits, so an order that refuses a release below it (`NOT_COVERED`) commits this one
/// and the rental is deleted.
#[tokio::test]
async fn a_release_carries_the_reserve_the_order_debits() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    market.state().orders_answer_releases = true;
    hosting.holds(&a, module());
    market.event(closed(&a.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(3).await;
    assert!(market.state().failures.is_empty());
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.life.used(), 0);
}

/// M G11, EP-02: an accepted release or close that the order refuses, as the seller wallet's
/// proven `tee.call.failed` shows, is sent again identically; without a refusal it is not.
#[tokio::test]
async fn a_release_or_close_the_order_refuses_is_sent_again() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.holds(&a, module());
    market.event(closed(&a.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    market.failed(&a.order, "sandbox.release_daughter", 1005);
    run.steps(2).await;
    let sent = market.state().sent.clone();
    let releases: Vec<_> = sent
        .iter()
        .filter(|c| c.method == "sandbox.release_daughter")
        .map(|c| (c.to, c.body.clone(), c.value))
        .collect();
    assert_eq!(releases.len(), 2);
    assert_eq!(releases[0], releases[1]);

    let b = order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&b));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    market.event(delivered(&b.order, 3_700));
    market.state().now = 3_700;
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.close"), 1);
    // A refusal of another method or of another order changes nothing.
    market.failed(&b.order, "sandbox.release_daughter", 1005);
    market.failed(&a.order, "sandbox.close", 1005);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.close"), 1);
    market.failed(&b.order, "sandbox.close", 1005);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.close"), 2);
}

/// §3, M G11, P19: an accepted invoice that the order refuses with `not_active`, as the seller
/// wallet's proven `tee.call.failed` shows, is sent again; a defect status such as `bad_cert`
/// is not, and without a refusal nothing is.
#[tokio::test]
async fn an_invoice_the_order_refuses_is_sent_again_only_after_not_active() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(8).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    // A refusal of another method changes nothing.
    market.failed(&a.order, "sandbox.close", 1401);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.failed(&a.order, "sandbox.invoice", 1401);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.failed(&a.order, "sandbox.invoice", 1003);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 2);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 2);
}

/// M G11: a refusal that names the W1 ingress nonce matches that call at its destination only;
/// another nonce or another destination changes nothing.
#[tokio::test]
async fn an_invoice_refusal_is_matched_by_its_nonce_and_destination() {
    let a = order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(8).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    let nonce = market.nonce_of("sandbox.invoice");
    market.failed_nonce(&a.order, nonce + 1000, 1003);
    market.failed_nonce(&order(0x46).order, nonce, 1003);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.failed_nonce(&a.order, nonce, 1003);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 2);
}

/// M G11, D3: a historical method-only refusal names no call; its outcome is unknown and it
/// authorizes no resend of the invoice, the close or the release.
#[tokio::test]
async fn a_historical_method_only_refusal_authorizes_no_resend() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(8).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    market.failed_method(&a.order, "sandbox.invoice", 1003);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);

    let b = order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&b));
    hosting.holds(&b, module());
    market.event(closed(&b.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
    market.failed_method(&b.order, "sandbox.release_daughter", 1005);
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.release_daughter"), 1);
}

/// GOSH Sandbox §5, S:119: `sandbox.close{}` forwards the G12 carrier of the canonical body `{}`
/// that the order requires; the wallet's `send` carries it as its last argument.
#[test]
fn the_close_forwards_the_canonical_empty_object() {
    let body = sandbox::close_call(&[0x44; 64]).send_body(10_000).unwrap();
    assert!(
        body.ends_with(&[6, 0, 0, 0, 2, 0, 0, 0, b'{', b'}']),
        "{body:?}"
    );
}

/// §§1, 3: after a restart, an accepted provisioning attempt that has no placement yet is never
/// provisioned again; for a closed order its slot stays charged until the attempt's resource
/// shows and is cleaned up.
/// Security Protocol S8.2, GOSH Sandbox §5: on an inference order the daughter's provisional
/// Session names its own inference wallet key; the seller funds that wallet's address once with
/// the exact Init charge, waits for the proved wallet Init and only then takes the final Session
/// on the assigning connection, whose evidence names that Init.
#[tokio::test]
async fn an_inference_order_funds_the_daughters_wallet_once_and_delivers_after_its_init() {
    let a = inference_order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().inference = true;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert!(matches!(
        run.phase(&a.order),
        Phase::Preparing { funded: None, buyer_identity, .. } if buyer_identity == Some((wallet_key(&a.order),[0x62;32]))
    ));
    // An unknown funding is not sent again without a proof.
    market.next("receive", Outcome::Unknown);
    run.steps(1).await;
    let wallet = sbc3::wallet(
        &release().network,
        &release().market_package_vector,
        &wallet_key(&a.order),
    )
    .unwrap();
    let funding = market.state().sent.last().cloned().unwrap();
    assert_eq!(
        (funding.to, funding.method.as_str(), funding.value),
        (
            wallet,
            "receive",
            1_010 + tee_market_api::ACCOUNT_START + tee_market_api::WALLET_BOOSTS_FUNDING
        )
    );
    run.steps(3).await;
    assert_eq!(market.sends("receive"), 1);
    assert!(matches!(
        run.phase(&a.order),
        Phase::Preparing {
            funded: Some(Outcome::Unknown),
            ..
        }
    ));
    // The seller's own proved Init comes first; the daughter answers once it sees it too.
    let init = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 2,
    };
    market
        .state()
        .wallet_inits
        .insert(wallet_key(&a.order), init);
    run.steps(1).await;
    assert!(matches!(run.phase(&a.order), Phase::Preparing { .. }));
    hosting.state().wallet_init = true;
    run.steps(1).await;
    let Phase::Delivering {
        delivery, evidence, ..
    } = run.phase(&a.order)
    else {
        panic!("{:?}", run.phase(&a.order))
    };
    assert_eq!(evidence.buyer_wallet_init, Some(init));
    assert_eq!(
        delivery
            .manifest
            .inference
            .map(|i| i.buyer_wallet.wallet_id()),
        Some(wallet_key(&a.order))
    );
    assert_eq!(delivery.evidence_sha256, evidence.sha256());
    run.steps(1).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(market.sends("receive"), 1);
}

/// Security Protocol S8.2, W1, P19: the funding of a daughter's inference wallet goes out again,
/// once and as it was, only when the seller wallet executed a later nonce and never its own; an
/// accepted one never does.
#[tokio::test]
async fn a_funding_that_the_wallet_passed_over_goes_out_anew() {
    for (first, ran, sends) in [
        (Outcome::Unknown, false, 2),
        (Outcome::Unknown, true, 1),
        (Outcome::Accepted, false, 1),
    ] {
        let case = format!("{first:?} {ran}");
        let a = inference_order(0x45);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().inference = true;
        market.next("receive", first);
        market.next("receive", Outcome::Unknown);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(8).await;
        market.state().now += 100_000;
        let lost = market.nonce_of("receive");
        market.state().executed.push(lost - 1);
        run.steps(3).await;
        assert_eq!(market.sends("receive"), 1, "{case}: an earlier nonce");
        market.state().executed_unknown = true;
        market.state().executed.push(lost + 1);
        if ran {
            market.state().executed.push(lost);
        }
        run.steps(3).await;
        assert_eq!(market.sends("receive"), 1, "{case}: a failed read");
        market.state().executed_unknown = false;
        // The new funding takes that nonce in this double, so the wallet runs it.
        run.steps(4).await;
        assert_eq!(market.sends("receive"), sends, "{case}");
        let sent = market.state().sent.clone();
        let calls = sent.iter().filter(|c| c.method == "receive");
        let mut calls = calls.map(|c| (c.to, &c.body, c.value));
        let original = calls.next().unwrap();
        assert!(calls.all(|c| c == original), "{case}");
    }
}

/// S8.2, W1, P19: each funding is judged by its own nonce, not by that of another order's.
#[tokio::test]
async fn a_lost_funding_is_told_from_the_funding_of_another_order() {
    for lost in [0, 1] {
        let orders = [inference_order(0x45), inference_order(0x46)];
        let (market, hosting) = fresh(&orders);
        hosting.state().inference = true;
        hosting.holds(&orders[0], vlek(3));
        hosting.holds(&orders[1], vlek(4));
        for _ in 0..3 {
            market.next("receive", Outcome::Unknown);
        }
        let mut run = Run::new(market.clone(), hosting, config(true, 2));
        run.steps(8).await;
        let r = release();
        let wallets = orders.map(|a| {
            let key = wallet_key(&a.order);
            sbc3::wallet(&r.network, &r.market_package_vector, &key).unwrap()
        });
        let fundings = |wallet: &A64| nonces_of(&market, wallet, "receive");
        let nonces = [fundings(&wallets[0]), fundings(&wallets[1])].concat();
        assert_eq!(nonces.len(), 2);
        // The wallet runs the other funding and the one that goes out anew.
        let next = market.state().sent.len() as u64 + 1;
        market.state().executed = vec![nonces[1 - lost], next];
        run.steps(4).await;
        assert_eq!(fundings(&wallets[lost]), [nonces[lost], next], "{lost}");
        assert_eq!(fundings(&wallets[1 - lost]), [nonces[1 - lost]], "{lost}");
    }
}

/// §5: a close while the seller prepares the inference wallet stops the rental: no funding,
/// no final Session, and the daughter is cleaned up.
#[tokio::test]
async fn a_close_while_preparing_the_inference_wallet_cleans_up() {
    let a = inference_order(0x46);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().inference = true;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    assert!(matches!(run.phase(&a.order), Phase::Preparing { .. }));
    market.event(closed(&a.order));
    run.steps(2).await;
    assert_eq!(market.sends("receive"), 0);
    assert_eq!(hosting.state().cleaned, [a.order]);
    assert_eq!(run.phase(&a.order), Phase::Done);
    assert!(run.life.connections.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_restart_with_an_attempt_without_placement_never_provisions_again() {
    let (pending, cancelled) = (order(0x41), order(0x43));
    let (market, hosting) = fresh(&[pending.clone(), cancelled.clone()]);
    for o in [&pending, &cancelled] {
        let id = sbc3::rental_correlation(&release().network, &o.order, &SELLER_WALLET);
        hosting.state().attempts.push(id);
    }
    market.event(closed(&cancelled.order));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 5));
    run.steps(3).await;
    assert_eq!(hosting.state().provisions, 0);
    assert_eq!(run.phase(&pending.order), Phase::Ordered);
    assert!(hosting.state().cleaned.is_empty());
    assert_eq!(run.life.used(), 2);
    hosting.holds(&cancelled, vlek(3));
    run.steps(1).await;
    assert_eq!(hosting.state().cleaned, [cancelled.order]);
    assert_eq!(run.life.used(), 1);
}

/// M 3.1: a pass starts every 5 s, once per block production time after a read without an answer,
/// and at once after a pass that took longer.
#[tokio::test(start_paused = true)]
async fn a_pass_longer_than_the_block_production_time_is_followed_at_once() {
    let (market, hosting) = fresh(&[]);
    {
        let mut s = market.state();
        s.period = std::time::Duration::from_secs(2);
        s.slow = Some(std::time::Duration::from_secs(6));
        s.discovery_fails = 2;
    }
    let start = tokio::time::Instant::now();
    let pass = run(Lifecycle::new(inputs()), &market, &hosting, &FakeAppraiser);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(14), pass).await;
    let at: Vec<u64> = market
        .state()
        .reads_at
        .iter()
        .map(|t| t.duration_since(start).as_secs())
        .collect();
    assert_eq!(at, [0, 6, 8, 13]);
}

/// Closing during a paid send still leaves its machine to be deleted.
#[tokio::test(start_paused = true)]
async fn closing_during_a_paid_send_keeps_the_order_for_cleanup() {
    let paid = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&paid));
    market.state().period = std::time::Duration::from_secs(1);
    hosting.state().close_during_send = Some(market.clone());
    market.configure(config(true, 1));
    let seller = run(Lifecycle::new(inputs()), &market, &hosting, &FakeAppraiser);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(30), seller).await;
    assert_eq!(hosting.state().provisions, 1);
    assert_eq!(hosting.state().cleaned, [paid.order]);
}

/// A machine that answers nothing holds up no other rental and has no time: its own rental waits
/// until the buyer closes the order.
#[tokio::test(start_paused = true)]
async fn a_silent_machine_holds_up_no_other_rental() {
    let second = std::time::Duration::from_secs(1);
    for path in ["connect", "/v1/sandbox/attest", "/v1/sandbox/assign"] {
        let (silent, other) = (order(0x44), order(0x45));
        let (market, hosting) = fresh(&[silent.clone(), other.clone()]);
        market.state().period = second;
        hosting.holds(&silent, vlek(3));
        hosting.holds(&other, vlek(4));
        hosting.state().unanswering = Some((vlek(3), path));
        let life = Lifecycle::new(inputs());
        market.configure(config(true, 2));
        let seller = run(life, &market, &hosting, &FakeAppraiser);
        let buyer = async {
            while nonces_of(&market, &other.order, "sandbox.invoice").is_empty() {
                tokio::time::sleep(second).await;
            }
            tokio::time::sleep(second * 7_200).await;
            assert!(hosting.state().cleaned.is_empty(), "{path}");
            assert!(nonces_of(&market, &silent.order, "sandbox.invoice").is_empty());
            market.event(closed(&silent.order));
            while hosting.state().cleaned.is_empty() {
                tokio::time::sleep(second).await;
            }
            assert_eq!(hosting.state().cleaned, [silent.order], "{path}");
        };
        let buyer = tokio::time::timeout(second * 10_000, buyer);
        tokio::select! {
            () = seller => unreachable!(),
            done = buyer => done.unwrap_or_else(|_| panic!("{path}: a rental waits for another")),
        }
    }
}

/// Waits until `done`, at most a minute of the paused clock.
async fn until(what: &str, done: impl Fn() -> bool) {
    let wait = async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let minute = std::time::Duration::from_secs(60);
    tokio::time::timeout(minute, wait).await.expect(what);
}

/// §§1-5: a daughter that gives no connection or no answer holds only its own rental: another one
/// is delivered meanwhile. The silent one is waited for only until its order is closed.
#[tokio::test(start_paused = true)]
async fn a_silent_daughter_holds_only_its_own_rental() {
    for silent in ["connection", "answer"] {
        let (a, b) = (order(0x41), order(0x42));
        let (market, hosting) = fresh(&[a.clone(), b.clone()]);
        market.configure(config(true, 2));
        market.state().period = std::time::Duration::from_secs(1);
        hosting.holds(&a, vlek(1));
        hosting.holds(&b, vlek(2));
        hosting.state().silent = Some((vlek(1).endpoint, silent));
        let served = async {
            until("the other rental is served", || {
                market.sends("sandbox.invoice") == 1
            })
            .await;
            assert_eq!(market.state().sent.last().unwrap().to, b.order);
            assert!(hosting.state().cleaned.is_empty());
            market.event(closed(&a.order));
            until("the closed rental is cleaned", || {
                hosting.state().cleaned == [a.order]
            })
            .await;
        };
        tokio::select! {
            () = run(Lifecycle::new(inputs()), &market, &hosting, &FakeAppraiser) => {}
            () = served => {}
        }
    }
}

/// §5: a delivered rental whose daughter stopped answering is closed at its paid end.
#[tokio::test(start_paused = true)]
async fn a_rental_with_a_silent_daughter_is_closed_at_its_paid_end() {
    let a = order(0x44);
    for silent in ["connection", "answer"] {
        let (delivered, market, hosting, _) = delivered_rental(&a).await;
        market.state().period = std::time::Duration::from_secs(1);
        hosting.state().silent = Some((vlek(1).endpoint, silent));
        // A new key, which the parent asks the daughter about.
        hosting.state().candidate = Some([0x14; 32]);
        let closed = async {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            assert_eq!(market.sends("sandbox.close"), 0);
            market.state().now = 3_700;
            until("the close goes out", || market.sends("sandbox.close") == 1).await;
        };
        tokio::select! {
            () = run(delivered.life, &market, &hosting, &FakeAppraiser) => {}
            () = closed => {}
        }
    }
}

/// An Active rental of `a` whose daughter delivered the Delivery this run certified.
async fn delivered_rental(a: &VerifiedOrder) -> (Run, FakeMarket, FakeHosting, Box<Delivery>) {
    let (market, hosting) = fresh(std::slice::from_ref(a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    let Phase::Delivering { delivery, .. } = run.phase(&a.order) else {
        panic!("{:?}", run.phase(&a.order))
    };
    market.event(delivered_of(&a.order, 3_700, &delivery.sha256()));
    run.steps(2).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    (run, market, hosting, delivery)
}

/// Extensions X12, Interfaces §4.4: when the live delivered daughter serves a new key, the parent
/// appraises its Boot and rekey Session on that connection, has the measured core sign the next
/// generation's RekeyAuthorization, verifies the daughter's Rekey under the original accounting
/// key and sends `sandbox.rekey` once; a consumed authorization whose answer was lost is resent
/// unchanged, `sandbox.rekey` is sent again only after a proven refusal, and the order's
/// `tee.sandbox.rekey` makes the new key current.
#[tokio::test]
async fn a_new_daughter_key_is_authorized_and_committed_once() {
    let a = order(0x44);
    let (mut run, market, hosting, delivery) = delivered_rental(&a).await;
    assert_eq!(
        market.sends("sandbox.rekey"),
        0,
        "the same key is no successor"
    );
    hosting.state().candidate = Some([0x14; 32]);
    hosting.state().fault = Some("rekey_lost");
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.rekey"), 0);
    hosting.state().fault = None;
    run.steps(1).await;
    let rekeys = hosting.state().rekeys.clone();
    assert_eq!(rekeys.len(), 2);
    assert_eq!(rekeys[0], rekeys[1]);
    assert_eq!(market.sends("sandbox.rekey"), 1);
    assert_eq!(
        market.state().signed,
        ["ASSIGNMENT", "LEASE_DELIVERED", "REKEY_AUTHORIZE"]
    );
    let call = market.state().sent.last().cloned().unwrap();
    assert_eq!((call.to, call.method.as_str()), (a.order, "sandbox.rekey"));
    // The method's body as the order decodes it: W1 `send` puts it after its own length, the
    // destination, method, value count and FUEL, and the two lengths of the body.
    let sent = call.send_body(7).unwrap();
    let rekey = SandboxRekey::from_canonical(&sent[4 + 64 + 8 + 4 + 16 + 4 + 4..]).unwrap();
    assert_eq!(rekey.delivery, *delivery);
    assert_eq!(rekey.record.generation, 1);
    assert_eq!(rekey.record.previous_binding_sha256, delivery.sha256());
    assert_eq!(rekey.session.tls_spki_sha256, [0x14; 32]);
    assert_eq!(rekey.record.session_sha256, rekey.session.sha256());
    assert!(sandbox_records::crypto::verify_strict(
        &delivery.manifest.accounting_pubkey,
        &rekey.record.sha256(),
        &rekey.signature
    ));
    // Only the key and the Boot digest change here.
    let unchanged = Session {
        boot_sha256: delivery.manifest.boot_sha256,
        tls_spki_sha256: delivery.manifest.tls_spki_sha256,
        ..rekey.session.clone()
    };
    assert_eq!(unchanged, delivery.manifest);
    // Accepted: nothing more until the order's event; a proven refusal sends it again.
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.rekey"), 1);
    market.failed(&a.order, "sandbox.rekey", 1001);
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.rekey"), 2);
    assert_eq!(market.state().sent.last().unwrap().body, call.body);
    market.event(rekey_event(
        &a.order,
        1,
        &rekey.record.sha256(),
        &rekey.session.sha256(),
    ));
    run.steps(2).await;
    assert_eq!(market.sends("sandbox.rekey"), 2);
    assert_eq!(hosting.state().rekeys.len(), 2);
    let committed = run.life.state().work[&a.order].committed.clone().unwrap();
    assert_eq!(committed.generation, 1);
    assert_eq!(committed.binding, rekey.record.sha256());
    assert_eq!(committed.session, rekey.session);
}

/// Extensions X12: a Rekey that the original accounting key did not sign is never submitted.
#[tokio::test]
async fn a_rekey_not_signed_by_the_original_accounting_key_is_never_submitted() {
    let a = order(0x44);
    let (mut run, market, hosting, _) = delivered_rental(&a).await;
    hosting.state().candidate = Some([0x14; 32]);
    hosting.state().fault = Some("rekey_signature");
    run.steps(3).await;
    assert_eq!(hosting.state().rekeys.len(), 3);
    assert_eq!(market.sends("sandbox.rekey"), 0);
}

/// The order's `tee.sandbox.rekey` of the last sent `sandbox.rekey`; the daughter serves its
/// opening and attests its Session from then on (Extensions X12).
fn commit_rekey(market: &FakeMarket, hosting: &FakeHosting, order: &A64) -> SandboxRekey {
    let call = market.state().sent.last().cloned().unwrap();
    assert_eq!(call.method, "sandbox.rekey");
    let bytes = hex::decode(call.body["bytes"].as_str().unwrap()).unwrap();
    let rekey = SandboxRekey::from_canonical(&bytes).unwrap();
    market.event(rekey_event(
        order,
        rekey.record.generation,
        &rekey.record.sha256(),
        &rekey.session.sha256(),
    ));
    let mut state = hosting.state();
    let opening = state.rekey_opening.take().unwrap();
    assert_eq!(opening.record, rekey.record);
    state.committed_rekeys.push(opening);
    state.rekey_reply = None;
    state.live = Some(rekey.session.clone());
    rekey
}

fn rekey_event(order: &A64, generation: u64, binding: &[u8; 32], session: &[u8; 32]) -> Event {
    order_event(
        order,
        sandbox::REKEY,
        vec![
            field("binding_sha256", "data", &hex::encode(binding)),
            field("boot_sha256", "data", &"00".repeat(32)),
            field("evidence_sha256", "data", &"00".repeat(32)),
            field("generation", "u64", &generation.to_string()),
            field("session_sha256", "data", &hex::encode(session)),
            field("signature", "data", &"00".repeat(64)),
        ],
    )
}

/// The last sent `sandbox.rekey`.
fn last_rekey(market: &FakeMarket) -> SandboxRekey {
    let call = market.state().sent.last().cloned().unwrap();
    assert_eq!(call.method, "sandbox.rekey");
    let bytes = hex::decode(call.body["bytes"].as_str().unwrap()).unwrap();
    SandboxRekey::from_canonical(&bytes).unwrap()
}

/// Extensions X12, X12.1: after a restart the parent recovers the original Delivery, its
/// carrier and evidence and the committed lineage from the appraised daughter, checked against
/// the order's verified digests, and the next replacement continues from exactly the committed
/// generation and binding.
#[tokio::test]
async fn a_restart_recovers_the_committed_lineage_and_rekeys_from_it() {
    let a = order(0x44);
    let (mut run, market, hosting, delivery) = delivered_rental(&a).await;
    hosting.state().candidate = Some([0x14; 32]);
    run.steps(1).await;
    let first = commit_rekey(&market, &hosting, &a.order);
    run.steps(1).await;
    let before = run.life.state().work[&a.order].committed.clone().unwrap();
    assert_eq!(before.generation, 1);
    // A restart keeps nothing; the order's events and the daughter's reads restore it.
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(2).await;
    assert_eq!(run.life.stage(&a.order), Some(Stage::Active));
    let recovered = run.life.state().work[&a.order].committed.clone().unwrap();
    assert_eq!(recovered, before);
    assert_eq!(recovered.binding, first.record.sha256());
    assert_eq!(market.sends("sandbox.rekey"), 1);
    // The next key: generation 2 after the committed binding.
    hosting.state().candidate = Some([0x15; 32]);
    run.steps(1).await;
    assert_eq!(market.sends("sandbox.rekey"), 2);
    let second = last_rekey(&market);
    assert_eq!(second.record.generation, 2);
    assert_eq!(second.record.previous_binding_sha256, first.record.sha256());
    assert_eq!(second.delivery, *delivery);
    assert_eq!(second.session.tls_spki_sha256, [0x15; 32]);
}

/// Security Protocol S5, Extensions X12.1: a foreign Delivery or a stale rekey opening from the
/// appraised daughter is lost continuity: no authorization, no `sandbox.rekey`. An unappraised
/// live opening, evidence that does not open its committed digest, or a lineage behind the
/// order gives no verified evidence and no spend; reads go on.
#[tokio::test]
async fn a_wrong_stale_or_foreign_opening_never_enables_a_rekey() {
    for (fault, lost) in [
        ("foreign_delivery", true),
        ("stale_rekey", true),
        ("live_unappraised", false),
        ("evidence", false),
        ("behind", false),
    ] {
        let a = order(0x44);
        let (mut run, market, hosting, _) = delivered_rental(&a).await;
        hosting.state().candidate = Some([0x14; 32]);
        run.steps(1).await;
        commit_rekey(&market, &hosting, &a.order);
        if fault == "behind" {
            // The order committed a generation the daughter does not serve.
            market.event(rekey_event(&a.order, 2, &[0x36; 32], &[0x37; 32]));
        } else {
            hosting.state().fault = Some(fault);
        }
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(2).await;
        hosting.state().candidate = Some([0x15; 32]);
        run.steps(3).await;
        let state = run.life.state();
        let work = &state.work[&a.order];
        assert_eq!(work.lost, lost, "{fault}");
        assert!(work.committed.is_none(), "{fault}");
        assert_eq!(market.sends("sandbox.rekey"), 1, "{fault}");
        let signed = market.state().signed.clone();
        assert_eq!(
            signed.iter().filter(|s| *s == "REKEY_AUTHORIZE").count(),
            1,
            "{fault}"
        );
    }
}

/// Extensions X12: a generation that the order commits while the daughter answers the recovery is
/// recovered next; the lineage without it is not kept.
#[tokio::test(start_paused = true)]
async fn a_generation_committed_during_the_recovery_is_not_lost() {
    let a = order(0x44);
    let (_, market, hosting, _) = delivered_rental(&a).await;
    let run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    let life = &run.life;
    hosting.state().silent = Some((vlek(1).endpoint, "answer"));
    let meanwhile = async {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        market.event(rekey_event(&a.order, 1, &[0x36; 32], &[0x37; 32]));
        let busy = BTreeSet::from([a.order]);
        let (due, _) = life.pass(&market, &hosting, &busy).await;
        assert!(due.is_empty(), "the rental is still with its daughter");
        hosting.state().silent = None;
    };
    tokio::join!(life.step(&market, &hosting, &FakeAppraiser), meanwhile);
    assert_eq!(life.state().work[&a.order].rekeys.len(), 1);
    assert!(life.state().work[&a.order].committed.is_none());
}

/// Extensions X12: a committed generation this run did not send drops the binding; until the
/// daughter's reads match it nothing is authorized or spent.
#[tokio::test]
async fn a_committed_generation_this_run_did_not_send_is_never_built_on() {
    let a = order(0x44);
    let (mut run, market, hosting, _) = delivered_rental(&a).await;
    market.event(rekey_event(&a.order, 1, &[0x36; 32], &[0x37; 32]));
    run.steps(1).await;
    assert!(run.life.state().work[&a.order].committed.is_none());
    hosting.state().candidate = Some([0x14; 32]);
    run.steps(3).await;
    assert!(run.life.state().work[&a.order].committed.is_none());
    assert!(!run.life.state().work[&a.order].lost);
    assert_eq!(market.sends("sandbox.rekey"), 0);
    assert!(!market.state().signed.iter().any(|s| s == "REKEY_AUTHORIZE"));
}

/// Interfaces §4.4: a daughter reached at another endpoint of its authenticated placement that
/// still serves the current key is retired deliberately: the parent takes the one-use challenge,
/// has the measured core sign the RekeyStart of the current binding and hands it over on that
/// connection. The same key at the same endpoint, a same-key renewal, is no rekey.
#[tokio::test]
async fn a_moved_daughter_with_the_current_key_gets_a_signed_rekey_start() {
    let a = order(0x44);
    let (mut run, market, hosting, delivery) = delivered_rental(&a).await;
    run.steps(2).await;
    assert_eq!(
        hosting.state().start_challenges,
        0,
        "the same key is no rekey"
    );
    assert!(hosting.state().starts.is_empty());
    assert!(!market.state().signed.iter().any(|k| k == "REKEY_START"));
    let moved = origin(9);
    for placed in hosting.state().resources.values_mut() {
        placed.endpoint = moved;
    }
    run.steps(1).await;
    let starts = hosting.state().starts.clone();
    assert_eq!(starts.len(), 1);
    assert_eq!(
        starts[0],
        (
            RekeyStart {
                network: release().network,
                lease: a.order,
                previous_binding_sha256: delivery.sha256(),
                challenge: [0x91; 32],
            },
            [0x79; 64]
        )
    );
    assert_eq!(hosting.state().start_challenges, 1);
    assert_eq!(market.sends("sandbox.rekey"), 0);
}

/// Extensions X12, T §22 mode 1: on the module route the parent authorizes a new daughter key
/// only with the module operator's proved recheck of the original order for exactly the
/// candidate Boot on the appraised hardware, and names that recheck in the authorization.
#[tokio::test]
async fn a_module_rekey_names_the_proved_recheck_of_the_candidate_boot() {
    let a = order(0x44);
    let (mut run, market, hosting, _) = delivered_rental(&a).await;
    let candidate = {
        let mut state = run.life.state();
        let Phase::Active { placed, .. } = &mut state.work.get_mut(&a.order).unwrap().phase else {
            panic!("not active")
        };
        let placed = placed.as_mut().unwrap();
        placed.lineage = module().lineage;
        Boot {
            tls_spki_sha256: [0x14; 32],
            ..boot(placed)
        }
        .sha256()
    };
    hosting.state().candidate = Some([0x14; 32]);
    let at = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xb2; 32],
        event_index: 4,
    };
    // No recheck, one of another Boot or of other hardware: nothing is authorized.
    for recheck in [
        None,
        Some((at, [0; 32], [0x77; 32])),
        Some((at, [1; 32], candidate)),
    ] {
        market.state().recheck = recheck;
        run.steps(1).await;
        assert!(hosting.state().rekeys.is_empty());
        assert_eq!(market.sends("sandbox.rekey"), 0);
    }
    market.state().recheck = Some((at, [0; 32], candidate));
    run.steps(1).await;
    let rekeys = hosting.state().rekeys.clone();
    assert_eq!(rekeys.len(), 1);
    assert_eq!(rekeys[0].recheck, Some(at));
    assert_eq!(rekeys[0].boot_sha256, candidate);
    assert_eq!(market.sends("sandbox.rekey"), 1);
}

/// The machine of a module daughter: its report names no CSP account.
struct ModuleMachine;

impl Appraiser for ModuleMachine {
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        let daughter = FakeAppraiser.appraise(evidence, collateral, report_data)?;
        Some(Daughter {
            csp_id: None,
            ..daughter
        })
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        FakeAppraiser.view(decision_block)
    }
    fn authority_until(&self, parent: &[u8; 32], until: u64) -> Option<u64> {
        FakeAppraiser.authority_until(parent, until)
    }
}

/// The K3 retirement of the daughter release and of the parent's miner release that this run knows:
/// the earlier one, or unestablished facts.
struct Retiring(Option<u64>);

impl Appraiser for Retiring {
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        FakeAppraiser.appraise(evidence, collateral, report_data)
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        FakeAppraiser.view(decision_block)
    }
    fn authority_until(&self, parent: &[u8; 32], until: u64) -> Option<u64> {
        // The miner release of the seller's registration.
        assert_eq!(*parent, [0; 32]);
        Some(until.min(self.0?))
    }
}

/// Security Protocol S4 "authority_until is the minimum known applicable exclusive authority
/// cutoff": the Decision of each signature ends at the known K3 retirement, or at the
/// registration's expiry without one; without the K3 facts the seller asks for no signature.
#[tokio::test]
async fn the_decision_ends_at_the_earliest_known_cutoff() {
    for (known, expected) in [
        (Some(EVENT_TIME + 60), vec![EVENT_TIME + 60; 2]),
        (Some(u64::MAX), vec![u64::MAX; 2]),
        (None, vec![]),
    ] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        for _ in 0..5 {
            run.step(&Retiring(known)).await;
        }
        let state = market.state();
        let ends: Vec<u64> = state.decisions.iter().map(|d| d.authority_until).collect();
        assert_eq!(ends, expected);
        assert_eq!(state.signed.len(), ends.len());
    }
}

/// An appraisal whose collateral ends at the given time, or that refuses the report now.
struct Collateral(Option<u64>);

impl Appraiser for Collateral {
    fn appraise(
        &self,
        evidence: &[u8],
        collateral: &[Vec<u8>],
        report_data: &[u8; 64],
    ) -> Option<Daughter> {
        let daughter = FakeAppraiser.appraise(evidence, collateral, report_data)?;
        Some(Daughter {
            collateral_expires_at: self.0?,
            ..daughter
        })
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        FakeAppraiser.view(decision_block)
    }
    fn authority_until(&self, parent: &[u8; 32], until: u64) -> Option<u64> {
        FakeAppraiser.authority_until(parent, until)
    }
}

/// Security Protocol S3, S4: the prepared Session's evidence is appraised again immediately before
/// the certificate. Refused by then, it gets no certificate and no invoice while the refusal
/// stands; accepted, its collateral's end is a cutoff of the Decision.
#[tokio::test]
async fn a_prepared_session_is_appraised_again_before_its_certificate() {
    for until in [EVENT_TIME + 60, u64::MAX] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(4).await;
        let prepared = run.phase(&a.order);
        assert!(matches!(prepared, Phase::Delivering { sent: None, .. }));
        for _ in 0..2 {
            run.step(&Collateral(None)).await;
        }
        assert_eq!(run.phase(&a.order), prepared);
        assert_eq!(market.state().signed, ["ASSIGNMENT"]);
        assert_eq!(market.sends("sandbox.invoice"), 0);
        run.step(&Collateral(Some(until))).await;
        assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
        let decision = market.state().decisions.last().copied().unwrap();
        assert_eq!(decision.authority_until, until);
        assert_eq!(market.sends("sandbox.invoice"), 1);
    }
}

/// Security Protocol S4: the parent signs one Assignment of an order, so after a lost answer the
/// seller asks again for the identical one on the connection whose challenge it answers, and the
/// rental goes on; no second challenge is requested.
#[tokio::test]
async fn a_lost_assignment_answer_is_asked_for_again_and_the_rental_goes_on() {
    for fault in ["lost", "assignment", "garbled"] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        market.state().sign_fault = Some(fault);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(5).await;
        assert_eq!(run.phase(&a.order), Phase::Placed(vlek(1)), "{fault}");
        assert!(hosting.state().assigned.is_empty(), "{fault}");
        market.state().sign_fault = None;
        run.steps(2).await;
        assert_eq!(market.sends("sandbox.invoice"), 1, "{fault}");
        assert_eq!(hosting.state().assign_challenges, 1, "{fault}");
        // A close while the answer is missing ends the rental without an assignment.
        let b = order(0x45);
        let (market, hosting) = fresh(std::slice::from_ref(&b));
        market.state().sign_fault = Some(fault);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(4).await;
        market.state().sign_fault = None;
        market.event(closed(&b.order));
        run.steps(2).await;
        assert_eq!(run.phase(&b.order), Phase::Done, "{fault}");
        assert!(hosting.state().assigned.is_empty(), "{fault}");
    }
}

/// The module daughter whose latest accepted answer is of the Nitro `epoch`.
fn of_epoch(epoch: u64) -> Placed {
    let mut placed = module();
    let boot_sha256 = boot(&placed).sha256();
    let lineage = placed.lineage.as_mut().unwrap();
    lineage.boot_sha256 = boot_sha256;
    lineage.current_nitro_epoch = epoch;
    placed
}

/// K4, GOSH Sandbox S3: a module answer of an older epoch, or an unopenable Nitro selection, gives
/// no assignment; a later recheck of the current epoch, read again, does.
#[tokio::test]
async fn a_module_answer_of_an_older_epoch_gives_no_assignment() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().creates = Some(of_epoch(0));
    let run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    for _ in 0..3 {
        run.step(&ModuleMachine).await;
    }
    assert_eq!(run.phase(&a.order), Phase::Placed(of_epoch(0)));
    for epoch in [Some(2_000), None] {
        market.state().nitro_epoch = Some(epoch);
        run.step(&ModuleMachine).await;
        assert!(market.state().signed.is_empty(), "{epoch:?}");
        assert_eq!(run.phase(&a.order), Phase::Placed(of_epoch(0)));
    }
    market.state().nitro_epoch = Some(Some(2_000));
    hosting.holds(&a, of_epoch(2_000));
    run.step(&ModuleMachine).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
}

/// GOSH Sandbox Security Protocol S4: the parent repeats S2/S3 immediately before LEASE_DELIVERED.
/// A Nitro epoch that rose after the assignment, or an unopenable selection, gives no certificate
/// and no invoice and keeps the assigned daughter; a recheck of the new epoch delivers it.
#[tokio::test]
async fn an_epoch_that_rose_after_the_assignment_withholds_the_delivery() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().creates = Some(of_epoch(0));
    let run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    for _ in 0..4 {
        run.step(&ModuleMachine).await;
    }
    let assigned = run.phase(&a.order);
    assert!(matches!(assigned, Phase::Delivering { sent: None, .. }));
    for epoch in [Some(2_000), None] {
        market.state().nitro_epoch = Some(epoch);
        run.step(&ModuleMachine).await;
        assert_eq!(market.state().signed, ["ASSIGNMENT"], "{epoch:?}");
        assert_eq!(market.sends("sandbox.invoice"), 0);
        assert_eq!(run.phase(&a.order), assigned);
    }
    market.state().nitro_epoch = Some(Some(2_000));
    hosting.holds(&a, of_epoch(2_000));
    run.step(&ModuleMachine).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
    assert_eq!(market.sends("sandbox.invoice"), 1);
}

/// Security Protocol S4: LEASE_DELIVERED is signed only for the order that is still funded. An
/// order whose money went, or whose balance no read shows, gets no certificate and no invoice and
/// keeps its assigned daughter; once it holds the money of §2, step 3 again, it is delivered.
#[tokio::test]
async fn an_order_that_lost_its_money_after_the_assignment_is_not_delivered() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    market.state().now = 1_000;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    let assigned = run.phase(&a.order);
    assert!(matches!(assigned, Phase::Delivering { sent: None, .. }));
    let storage = Rent {
        last_paid: 1_000,
        bytes: 1_000_000,
        ..Rent::default()
    };
    let needed = sandbox::held(a.rent).unwrap();
    let needed = needed + storage.owed(1_000).unwrap();
    market.state().rent = Some(Ok(Some(storage)));
    for balance in [Ok(needed - 1), Err("unavailable".into())] {
        market.state().balance = Some(balance);
        run.steps(2).await;
        assert_eq!(market.state().signed, ["ASSIGNMENT"]);
        assert_eq!(market.sends("sandbox.invoice"), 0);
        assert_eq!(run.phase(&a.order), assigned);
    }
    market.state().balance = Some(Ok(needed));
    run.steps(1).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(hosting.state().provisions, 1);
}

/// Security Protocol S4: without a registration of its wallet the seller asks the measured core
/// for no ASSIGNMENT signature.
#[tokio::test]
async fn no_assignment_is_signed_without_a_registration() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    market.state().registration_fails = usize::MAX;
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(6).await;
    assert!(market.state().signed.is_empty());
    assert!(hosting.state().assigned.is_empty());
    market.state().registration_fails = 0;
    run.steps(6).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT", "LEASE_DELIVERED"]);
}

/// The seller's registration, renewed after every order was created.
const RENEWED: u64 = EVENT_TIME + 60;

/// `a` was delivered once, with one machine and one Assignment, by the decision at the renewed
/// registration's block.
fn assert_delivered_once(market: &FakeMarket, hosting: &FakeHosting, a: &VerifiedOrder) {
    assert_eq!(market.sends("sandbox.invoice"), 1);
    let signed = |kind| market.state().signed.iter().filter(|k| *k == kind).count();
    assert_eq!((signed("ASSIGNMENT"), signed("LEASE_DELIVERED")), (1, 1));
    let state = hosting.state();
    assert_eq!(state.provisions, 1);
    let [(delivery, evidence, decision)] = &state.handoffs[..] else {
        panic!("{} handoffs", state.handoffs.len())
    };
    assert_eq!(delivery.manifest.lease, a.order);
    assert_eq!(evidence.assignment.lease, a.order);
    assert_eq!(
        (decision.block_id, decision.checkpoint_time),
        ([0x77; 32], RENEWED)
    );
}

/// Security Protocol S2, S4, Extensions X12: an order created before the seller's newest
/// registration is delivered, by a decision at that registration's block: one that waited for a
/// place, one whose machine was starting, also over a restart of the seller, and one whose
/// Session was already prepared, with inference too.
#[tokio::test]
async fn an_order_before_the_newest_registration_is_delivered_once() {
    for case in ["waited", "starting", "restarted", "prepared", "inference"] {
        let a = match case {
            "inference" => inference_order(0x44),
            _ => order(0x44),
        };
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        let mut run = Run::new(market.clone(), hosting.clone(), config(case != "waited", 1));
        match case {
            "waited" => {
                run.steps(2).await;
                assert_eq!(run.phase(&a.order), Phase::Waiting);
                market.configure(config(true, 1));
            }
            "starting" | "restarted" => {
                hosting.state().creates = None;
                run.steps(3).await;
                assert_eq!(run.phase(&a.order), Phase::Ordered);
                hosting.holds(&a, vlek(1));
            }
            "inference" => {
                hosting.state().inference = true;
                run.steps(5).await;
                hosting.state().wallet_init = true;
                let init = Checkpoint {
                    block_id: [0xb1; 32],
                    transaction_id: [0xc1; 32],
                    event_index: 2,
                };
                market
                    .state()
                    .wallet_inits
                    .insert(wallet_key(&a.order), init);
                run.steps(1).await;
            }
            _ => run.steps(4).await,
        }
        let prepared = match case {
            "prepared" | "inference" => match run.phase(&a.order) {
                Phase::Delivering { evidence, .. } => Some(evidence),
                other => panic!("{case}: {other:?}"),
            },
            _ => None,
        };
        market.state().registered_at = RENEWED;
        if case == "restarted" {
            run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        }
        run.steps(8).await;
        assert_delivered_once(&market, &hosting, &a);
        // X12.2: a fresh Session with the original Boot and Assignment.
        if let Some(prepared) = prepared {
            let evidence = hosting.state().handoffs[0].1.clone();
            assert_ne!(evidence.session.challenge, prepared.session.challenge);
            let original = DeliveryEvidence {
                session: evidence.session.clone(),
                session_view: evidence.session_view.clone(),
                ..*prepared
            };
            assert_eq!(evidence, original, "{case}");
        }
        market.event(delivered(&a.order, EVENT_TIME + 3_700));
        run.steps(3).await;
        assert_eq!(run.life.stage(&a.order), Some(Stage::Active), "{case}");
        assert_delivered_once(&market, &hosting, &a);
    }
}

/// Extensions X12.2: a sent invoice keeps its decision over a renewed registration while its
/// outcome is unknown; after the order's proved `not_active`, or its `bad_cert` of the certificate
/// older than that registration, the delivery goes out once more, by a fresh Session and the
/// decision at the renewed registration. A failed read of the registration loses no refusal.
#[tokio::test]
async fn only_a_refused_invoice_gives_way_to_the_renewed_registration() {
    for (outcome, status) in [
        (Outcome::Accepted, 1003),
        (Outcome::Unknown, 1003),
        (Outcome::Accepted, 1401),
        (Outcome::Unknown, 1401),
    ] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        market.next("sandbox.invoice", outcome);
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(5).await;
        let sent = run.phase(&a.order);
        market.state().registered_at = RENEWED;
        run.steps(4).await;
        assert_eq!(run.phase(&a.order), sent);
        assert_eq!(market.sends("sandbox.invoice"), 1);
        assert_eq!(hosting.state().handoffs.len(), 1);
        market.failed(&a.order, "sandbox.invoice", status);
        market.state().registration_fails = 1;
        run.steps(6).await;
        assert_eq!(market.sends("sandbox.invoice"), 2);
        let handoffs = hosting.state().handoffs.clone();
        let [(first, _, old), (second, _, new)] = &handoffs[..] else {
            panic!("{} handoffs", handoffs.len())
        };
        assert_ne!(first.attestation_challenge, second.attestation_challenge);
        assert_eq!(
            (old.checkpoint_time, new.checkpoint_time),
            (EVENT_TIME, RENEWED)
        );
        assert_eq!(hosting.state().provisions, 1);
        // A certificate at the current registration that the order refuses is a defect.
        market.failed(&a.order, "sandbox.invoice", 1401);
        run.steps(4).await;
        assert_eq!(market.sends("sandbox.invoice"), 2);
    }
}

/// S2, S4: the order must still be pending at the renewed registration's block: one closed by
/// then gets no certificate, and its machine is cleaned up.
#[tokio::test]
async fn an_order_closed_before_the_renewed_registration_is_not_delivered() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(4).await;
    market.state().registered_at = RENEWED;
    market.state().before_registration = Some(closed(&a.order));
    run.steps(1).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    run.steps(3).await;
    assert_eq!(market.state().signed, ["ASSIGNMENT"]);
    assert_eq!(market.sends("sandbox.invoice"), 0);
    assert_eq!(hosting.state().cleaned, [a.order]);
}

#[path = "sandbox_run_rule_tests.rs"]
mod rule_tests;

/// The appraiser of a pass that could not read the verifier's policy: it answers nothing.
struct NoPolicy;

impl Appraiser for NoPolicy {
    fn appraise(&self, _: &[u8], _: &[Vec<u8>], _: &[u8; 64]) -> Option<Daughter> {
        None
    }
    fn view(&self, _: &[u8; 32]) -> Option<AppraisalView> {
        None
    }
    fn authority_until(&self, _: &[u8; 32], _: u64) -> Option<u64> {
        None
    }
}

/// Security Protocol S2: an unknown read is tried again. While the verifier's policy cannot be
/// read, the seller asks the daughter for no final Session and changes nothing, and the next pass
/// delivers the paid order: one whose Session a renewed registration made old, and one whose
/// inference wallet has just run its Init.
#[tokio::test]
async fn a_failed_policy_read_before_the_final_session_stalls_no_order() {
    for inference in [false, true] {
        let a = match inference {
            true => inference_order(0x44),
            false => order(0x44),
        };
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().inference = inference;
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(if inference { 5 } else { 4 }).await;
        if inference {
            hosting.state().wallet_init = true;
            let init = Checkpoint {
                block_id: [0xb1; 32],
                transaction_id: [0xc1; 32],
                event_index: 2,
            };
            let key = wallet_key(&a.order);
            market.state().wallet_inits.insert(key, init);
        }
        market.state().registered_at = RENEWED;
        let before = run.phase(&a.order);
        run.step(&NoPolicy).await;
        assert_eq!(run.phase(&a.order), before, "inference: {inference}");
        run.steps(4).await;
        assert_delivered_once(&market, &hosting, &a);
    }
}

/// The reads of the verifier's policy: each one fails while the daughter that consumed its
/// Assignment keeps back a Session. Counts the failed ones.
struct FailsMeanwhile(FakeHosting, Mutex<usize>);

#[async_trait]
impl Authorization for FailsMeanwhile {
    async fn appraiser(&self) -> Arc<dyn Appraiser> {
        let state = self.0.state();
        if state.silent.is_none() || state.assigned.is_empty() {
            return Arc::new(FakeAppraiser);
        }
        *self.1.lock().unwrap() += 1;
        Arc::new(NoPolicy)
    }
}

/// Security Protocol S2: a read of the verifier's policy that fails beside the exchange with a
/// daughter decides nothing for it: the first Session after the Assignment, the final one or the
/// one of the key preparation, is judged by the policy that its pass had read, and the paid order
/// is delivered.
#[tokio::test(start_paused = true)]
async fn a_policy_read_that_fails_beside_the_first_session_stalls_no_order() {
    for inference in [false, true] {
        let a = match inference {
            true => inference_order(0x44),
            false => order(0x44),
        };
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        market.configure(config(true, 1));
        market.state().period = std::time::Duration::from_secs(1);
        market.state().registered_at = RENEWED;
        if inference {
            let init = Checkpoint {
                block_id: [0xb1; 32],
                transaction_id: [0xc1; 32],
                event_index: 2,
            };
            let key = wallet_key(&a.order);
            market.state().wallet_inits.insert(key, init);
        }
        hosting.state().inference = inference;
        hosting.state().wallet_init = inference;
        hosting.state().silent = Some((vlek(1).endpoint, "session"));
        let policy = FailsMeanwhile(hosting.clone(), Mutex::new(0));
        let delivered = async {
            until("a read fails", || *policy.1.lock().unwrap() > 0).await;
            hosting.state().silent = None;
            until("the delivery", || market.sends("sandbox.invoice") == 1).await;
        };
        tokio::select! {
            () = run(Lifecycle::new(inputs()), &market, &hosting, &policy) => {}
            () = delivered => {}
        }
        assert_delivered_once(&market, &hosting, &a);
    }
}

/// After definitive native refusal, a pending rental can retry only through
/// the existing provisioning admission gate. An unresolved attempt stays held.
#[tokio::test]
async fn refused_ordered_rental_reenters_provisioning_only_while_eligible() {
    for enabled in [false, true] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.state().creates = None;
        hosting.state().outcomes = vec![Outcome::Unknown];
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(6).await;
        assert_eq!(run.phase(&a.order), Phase::Ordered);
        assert_eq!(hosting.state().provisions, 1);
        // The native receiver's definitive refusal is observed by Hosting::find.
        hosting.state().attempts.clear();
        market.configure(config(enabled, 1));
        run.steps(4).await;
        assert_eq!(hosting.state().provisions, if enabled { 2 } else { 1 });
        if enabled {
            assert_eq!(run.phase(&a.order), Phase::Ordered);
        } else {
            assert_eq!(run.phase(&a.order), Phase::Waiting);
            assert_eq!(run.life.used(), 0);
        }
    }
}

/// Sandbox §5: a delivery fixes the paid end even while the hosting route
/// cannot recover the placement. Closing does not require provisioning again.
#[tokio::test]
async fn a_delivered_order_without_a_placement_still_closes_at_expiry() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().attempts.push(sbc3::rental_correlation(
        &release().network,
        &a.order,
        &SELLER_WALLET,
    ));
    market.event(delivered(&a.order, 3_700));
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.close"), 0);
    market.state().now = 3_700;
    run.steps(3).await;
    assert_eq!(market.sends("sandbox.close"), 1);
    assert_eq!(hosting.state().provisions, 0);
}

#[path = "sandbox_run_outage_tests.rs"]
mod outage;
#[tokio::test]
async fn only_the_orders_failed_release_to_the_operator_allows_a_second_request() {
    // G6: the Order's fixed reserve never covers what ran out of it once, so 31 is not asked for again.
    for (status, sends) in [("102", 2), ("31", 1)] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.holds(&a, module());
        market.event(closed(&a.order));
        market.state().orders_answer_releases = true;
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(1).await;
        assert_eq!(market.sends("sandbox.release_daughter"), 1);
        let release = release();
        let to = sbc3::operator_order(
            &release.network,
            &release.market_package_vector,
            &[0x0a; 32],
        )
        .unwrap();
        let failed = |to: A64| {
            order_event(
                &a.order,
                sandbox::CALL_FAILED,
                vec![
                    field("cause_msg_hash", "data", &"ab".repeat(32)),
                    field(
                        "method",
                        "u64",
                        &crate::method_id("miner.order.release_daughter").to_string(),
                    ),
                    field("status", "u64", status),
                    field(
                        "to",
                        "address",
                        &format!("{}:{}", hex::encode(&to[..32]), hex::encode(&to[32..])),
                    ),
                ],
            )
        };
        market.event(failed([9; 64]));
        market.event(failed(to));
        run.steps(1).await;
        assert!(hosting.state().cleaned.is_empty());
        assert_eq!(market.sends("sandbox.release_daughter"), sends);
        run.steps(1).await;
        assert_eq!(hosting.state().cleaned, vec![a.order; sends - 1]);
        assert_eq!(market.sends("sandbox.release_daughter"), sends);
    }
}

async fn funding_restart(refused: bool) {
    let a = inference_order(0x45);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().inference = true;
    market
        .state()
        .outcomes
        .insert("receive".into(), vec![Outcome::Refused]);
    let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
    run.steps(5).await;
    assert_eq!(market.sends("receive"), 1);
    if !refused {
        market.state().sent.clear();
        market.state().sent_at.clear();
    }
    restart_pending(&mut run);
    run.steps(5).await;
    let before = usize::from(refused);
    assert_eq!(market.sends("receive"), before);
    market.state().now += 12_000;
    market.state().executed_unknown = true;
    run.steps(3).await;
    assert_eq!(market.sends("receive"), before);
    market.state().executed_unknown = false;
    run.steps(20).await;
    assert_eq!(market.sends("receive"), before + 1);
    market.state().wallet_inits.insert(
        wallet_key(&a.order),
        Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 2,
        },
    );
    hosting.state().wallet_init = true;
    run.steps(5).await;
    assert_eq!(market.sends("sandbox.invoice"), 1);
    assert_eq!(market.sends("receive"), before + 1);
}

#[tokio::test]
async fn sandbox_funding_stop_before_the_send() {
    funding_restart(false).await;
}

#[tokio::test]
async fn sandbox_funding_refused_then_restart() {
    funding_restart(true).await;
}

#[tokio::test]
async fn an_invoice_out_of_fuel_is_not_sent_again() {
    let a = order(0x44);
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    let mut run = Run::new(market.clone(), hosting, config(true, 1));
    run.steps(8).await;
    let method = "sandbox.invoice";
    let nonce = market.nonce_of(method);
    market.failed_nonce(&a.order, nonce, 31);
    run.steps(3).await;
    assert_eq!(market.sends(method), 1);
}

#[tokio::test]
async fn a_refused_forwarded_release_blocks_deletion_and_one_out_of_fuel_is_not_repeated() {
    for (status, sends) in [("56", 2), ("31", 1)] {
        let a = order(0x44);
        let (market, hosting) = fresh(std::slice::from_ref(&a));
        hosting.holds(&a, module());
        market.event(closed(&a.order));
        let mut run = Run::new(market.clone(), hosting.clone(), config(true, 1));
        run.steps(2).await;
        let r = release();
        let to = sbc3::operator_order(&r.network, &r.market_package_vector, &[0x0a; 32]).unwrap();
        market.event(release_requested(&a.order, [0x0a; 32], 7));
        market.event(order_event(
            &a.order,
            sandbox::CALL_FAILED,
            vec![
                field("cause_msg_hash", "data", &hex::encode([7; 32])),
                field(
                    "method",
                    "u64",
                    &crate::method_id("miner.order.release_daughter").to_string(),
                ),
                field("status", "u64", status),
                field(
                    "to",
                    "address",
                    &format!("{}:{}", hex::encode(&to[..32]), hex::encode(&to[32..])),
                ),
            ],
        ));
        run.steps(2).await;
        assert!(hosting.state().cleaned.is_empty());
        assert_eq!(market.sends("sandbox.release_daughter"), sends);
    }
}
