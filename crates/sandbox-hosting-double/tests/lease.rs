//! Two leases over the hosting double: the seller program's production Sandbox run
//! (`tee_seller::sandbox_run::run`) discovers a customer order, provisions a daughter with the
//! real supervisor, appraises its Boot, assigns it, has the delivery certified by the parent and
//! sends the W4 delivery; the customer client then opens the session over TLS pinned to the
//! attested key, installs its own software in the workload and runs it (GOSH Sandbox §§2-5,
//! Interfaces §§4.2-4.3, 5). A funded order that selects another seller is never provisioned.
//!
//! The chain is an in-memory ledger: the order contract's verified facts for the seller program
//! and the supervisor, and the measured parent's signer. All evidence is synthetic test evidence,
//! never TEE or hardware evidence.

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, Verifier};
use rand_core::{OsRng, RngCore};
use sandbox_client::connection::call;
use sandbox_client::envd::{self, Outcome as Run, Output};
use sandbox_client::lifecycle::VerifiedDelivery as CustomerDelivery;
use sandbox_client::order::{prepare, Features, Prepared, Request};
use sandbox_client::session;
use sandbox_hosting_double::{synthetic, Daughters, SupervisorHosting};
use sandbox_records::canon::{Origin, Reader};
use sandbox_records::sbc3::{self, Carrier, Certificate, Preimage, Registration};
use sandbox_records::{
    Artifacts, Assignment, Boot, Checkpoint, DaughterManifest, Decision, Delivery, LeaseDelivered,
    NetworkRelease, OrderInitV2, Profile, ProfileEntry, Record, Scope, A64,
};
use sandbox_supervisor::lease::{Chain, CommittedDelivery, Parent, PendingOrder};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tee_seller::address;
use tee_seller::avm_events::{Event, EventField};
use tee_seller::daughter::{Appraiser, Authorization, DaughterAppraiser, Trust};
use tee_seller::sandbox::{self, Delivered, Outcome, VerifiedOrder};
use tee_seller::sandbox_run::{self, Assignments, Inputs, Lifecycle, Market, Submission};
use tee_seller::WalletCall;
use tokio::sync::watch;

use tee_seller::method_id;
use tee_seller::sandbox::Closed as SandboxClosed;
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

const CUSTOMER: u8 = 1;
const ACCESS: u8 = 2;
const PARENT: u8 = 0x31;
const DIRECT: u8 = 0x41;
const SELLER: u8 = 0x61;
const SELLER_ID: [u8; 32] = [0x76; 32];
const RELEASE_ID: [u8; 32] = [6; 32];
const MINER: [u8; 32] = [0x33; 32];
/// The network's block production time of the ledger, the value `tee-seller`'s network tests
/// read from `time_to_produce_block_millis`.
const BLOCK: Duration = Duration::from_millis(330);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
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

/// The DaughterManifest opening of RELEASE_ID from the release distribution.
fn manifest() -> Vec<u8> {
    DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: RELEASE_ID,
        launch: sandbox_records::Launch::Uki {
            image_sha256: RELEASE_ID,
            measurements: synthetic::measurements(RELEASE_ID),
            vlek_miner_release: Some(MINER),
        },
        service_binding: release().service_binding(),
        source: sandbox_records::Source {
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
    }
    .to_canonical()
}

/// The shared core's appraisal of RELEASE_ID, authorized by its proved K3 admission and the
/// effective V2 CSP entry of its VLEK miner release, under the synthetic test root's policy, with
/// the proved selection of the SNP verifier (Extensions X12).
fn appraiser() -> DaughterAppraiser {
    let k3 = tee_seller::daughter_chain::code_store(&release()).unwrap();
    let mut facts = vec![fx::daughter_admitted(
        &k3,
        &RELEASE_ID,
        &sandbox_records::crypto::sha256(&manifest()),
        "snp",
        Some(MINER),
    )];
    facts.push(fx::miner_release(&k3, &MINER, &[synthetic::CSP_ID]));
    // K4: the pinned executable of the SNP verifier opens its current selection.
    let rule = serde_json::to_value(synthetic::trust()).unwrap();
    let (verifier_wasm, code_hash) = fx::rules_wasm("snp:*:*", 0, false, rule.clone(), rule);
    let trust = Trust {
        critical_at: 0,
        verifier_wasm,
    };
    let snp = tee_seller::daughter_chain::verifier(&release(), "snp").unwrap();
    let selected = fx::code_selected(&snp, &[0x5d; 32], &code_hash);
    DaughterAppraiser::authorized(
        &trust,
        &release(),
        &manifest(),
        &facts,
        &[selected],
        synthetic::NOW,
    )
    .unwrap()
}

/// The facts that authorize `appraiser` do not change during the run.
struct Unchanged;

#[async_trait]
impl Authorization for Unchanged {
    async fn appraiser(&self) -> Arc<dyn Appraiser> {
        Arc::new(appraiser())
    }
}

fn seller_wallet() -> A64 {
    let r = release();
    sbc3::wallet(&r.network, &r.market_package_vector, &SELLER_ID).unwrap()
}

/// The seller wallet's W3 registration of the measured parent, as W4 stamps it.
fn registration() -> Registration {
    let mut r = [0u8; sbc3::REGISTRATION_LEN];
    r[..32].copy_from_slice(&public(PARENT));
    r[32..64].copy_from_slice(&[0x22; 32]);
    r[64] = 2;
    r[65..97].copy_from_slice(&MINER);
    r[97..105].copy_from_slice(&now_s().to_le_bytes());
    r[105..].copy_from_slice(&u64::MAX.to_le_bytes());
    Registration(r)
}

fn field(name: &str, kind: &str, value: &str) -> EventField {
    EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value.into()),
    }
}

/// The order contract's `order_created` of `order`, no earlier than the registration.
fn order_created(order: &A64) -> Event {
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "aa".repeat(32),
        lt: "0".into(),
        time: now_s(),
        seq: 0,
        kind: "EXTERNAL".into(),
        event_class: "1300".into(),
        event_name: sandbox::ORDER_CREATED.into(),
        topics: vec![hex::encode(order)],
        fields: Vec::new(),
        parts: Vec::new(),
    }
}

/// The order contract's `lease_delivered` of `order`.
fn lease_delivered(order: &A64, d: &Delivered) -> Event {
    let committed = format!(
        "{}:{}",
        hex::encode(&d.seller_wallet[..32]),
        hex::encode(&d.seller_wallet[32..])
    );
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "bb".repeat(32),
        lt: "1".into(),
        time: d.starts_at,
        seq: 0,
        kind: "EXTERNAL".into(),
        event_class: "1300".into(),
        event_name: sandbox::LEASE_DELIVERED.into(),
        topics: vec![hex::encode(order)],
        fields: vec![
            field("data_sha256", "data", &hex::encode(d.digest)),
            field("ends_at", "u64", &d.ends_at.to_string()),
            field("rent", "u128", &d.rent.to_string()),
            field("seller_wallet", "address", &committed),
            field("starts_at", "u64", &d.starts_at.to_string()),
        ],
        parts: Vec::new(),
    }
}

/// The in-memory chain: the open order, its events and its committed delivery.
#[derive(Default)]
struct State {
    orders: Vec<VerifiedOrder>,
    events: BTreeMap<A64, Vec<Event>>,
    deliveries: BTreeMap<A64, (CommittedDelivery, Delivered, Vec<u8>)>,
    sent: Vec<String>,
}

struct Ledger {
    assignments: Assignments,
    state: Mutex<State>,
    delivered: watch::Sender<Option<A64>>,
}

impl Ledger {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The order contract's `sandbox.invoice`: W4 stamps the seller wallet's registration; the
    /// certificate of the parent must certify the Delivery opening it carries for this seller.
    fn invoice(&self, call: &WalletCall) -> Outcome {
        let bytes =
            hex::decode(call.body["bytes"].as_str().unwrap_or_default()).unwrap_or_default();
        let Ok(carrier) = Carrier::parse(&bytes) else {
            return Outcome::Refused;
        };
        let Some(Ok(delivery)) = carrier.delivery.map(Delivery::from_canonical) else {
            return Outcome::Refused;
        };
        let stamped = Carrier {
            registration: registration(),
            ..carrier
        };
        let Ok(certificate) = Certificate::parse(&carrier.certificate) else {
            return Outcome::Refused;
        };
        let order = call.to;
        let mut state = self.state();
        let Some(terms) = state
            .orders
            .iter()
            .find(|o| o.order == order)
            .map(|o| o.terms.clone())
        else {
            return Outcome::Refused;
        };
        if state.deliveries.contains_key(&order)
            || certificate.preimage.scope
                != sbc3::scope(&release().network, &order, &seller_wallet())
            || certificate.preimage.digest != delivery.sha256()
            || !certificate.verify(&public(PARENT))
        {
            return Outcome::Refused;
        }
        let starts_at = now_s();
        let delivered = Delivered {
            seller_wallet: seller_wallet(),
            digest: delivery.sha256(),
            starts_at,
            ends_at: starts_at + terms.seconds,
            rent: terms.rent().unwrap(),
        };
        state
            .events
            .entry(order)
            .or_default()
            .push(lease_delivered(&order, &delivered));
        let committed = CommittedDelivery {
            delivery,
            carrier: stamped.stamped(),
            ends_at: delivered.ends_at,
            chain_time_s: starts_at,
        };
        let opening = carrier.delivery.unwrap_or_default().to_vec();
        state
            .deliveries
            .insert(order, (committed, delivered, opening));
        drop(state);
        self.delivered.send_replace(Some(order));
        Outcome::Accepted
    }

    fn close(&self, order: A64) {
        let mut state = self.state();
        let (starts_at, ends_at, rent) = {
            let delivered = &state.deliveries[&order].1;
            (delivered.starts_at, delivered.ends_at, delivered.rent)
        };
        let closed_at = now_s();
        let price = rent / u128::from(ends_at - starts_at);
        let paid = price * u128::from(closed_at.min(ends_at) - starts_at);
        let bill = SandboxClosed {
            delivered: true,
            closed_at,
            starts_at,
            ends_at,
            paid,
            rent_refund: rent - paid,
            refund: rent - paid,
        };
        let closed = fx::sandbox_closed(&order, &bill, 0x45);
        state.events.entry(order).or_default().push(closed);
    }
}

/// The seller program's chain, seller wallet and measured parent signer.
#[async_trait]
impl Market for Ledger {
    async fn funded_before(&self, _wallet: &A64, _to: &A64, _since: u64) -> Result<bool, String> {
        Err("the direct rental has no inference wallet".into())
    }

    fn assignments(&self) -> &Assignments {
        &self.assignments
    }

    async fn save_assignments(&self) -> bool {
        true
    }

    /// The direct route reads no Nitro selection.
    async fn current_nitro_epoch(&self) -> Option<u64> {
        None
    }
    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<VerifiedOrder>, Option<String>), String> {
        let state = self.state();
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        Ok((
            state.orders[from..].to_vec(),
            Some(state.orders.len().to_string()),
        ))
    }
    async fn order_events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        let state = self.state();
        // The order's own `order_created` comes first, the decision checkpoint of its signing.
        let mut all = vec![order_created(order)];
        all.extend(state.events.get(order).cloned().unwrap_or_default());
        let from: usize = after.as_deref().map_or(0, |a| a.parse().unwrap());
        Ok((all[from..].to_vec(), Some(all.len().to_string())))
    }
    async fn call_failures(
        &self,
        _wallet: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        Ok((Vec::new(), after))
    }
    /// GOSH Sandbox §1: the seller's committed configuration, one `configured` of its service.
    async fn configured(
        &self,
        service: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        assert_eq!(
            *service,
            sandbox::service_address(&release(), &SELLER_ID).unwrap()
        );
        if after.is_some() {
            return Ok((Vec::new(), after));
        }
        let profile = hex::encode(profile().to_canonical());
        let configured = Event {
            event_name: sandbox::CONFIGURED.into(),
            src_dapp_id: hex::encode(&service[..32]),
            src_account: hex::encode(&service[32..]),
            topics: vec![hex::encode(service)],
            fields: vec![
                field("enabled", "u64", "1"),
                field("min_price_per_second", "u128", "5"),
                field("profile", "data", &profile),
                field("slots", "u64", "1"),
            ],
            ..order_created(service)
        };
        Ok((vec![configured], Some("1".into())))
    }
    async fn buyer_wallet_init(&self, _key: &[u8; 32]) -> Option<Checkpoint> {
        None
    }
    async fn rent(&self, _account: &A64) -> Result<Option<sandbox::Rent>, String> {
        Ok(None)
    }
    async fn funds(&self, _order: &A64) -> Result<Option<(u128, sandbox::Rent)>, String> {
        let rent = sandbox::Rent {
            last_paid: now_s() as u32,
            ..Default::default()
        };
        Ok(Some((u128::MAX, rent)))
    }
    async fn send(&self, call: WalletCall) -> Submission {
        self.state().sent.push(call.method.clone());
        let outcome = match call.method.as_str() {
            "sandbox.invoice" => self.invoice(&call),
            _ => Outcome::Refused,
        };
        Submission {
            outcome,
            nonce: None,
            status: None,
        }
    }
    /// No call of this ledger has an unknown outcome.
    async fn executed(&self, _: &A64, _: (u64, &A64), _: u64) -> Result<Option<bool>, String> {
        unreachable!("no call has an unknown outcome")
    }
    async fn registration(&self, wallet: &A64) -> Option<sandbox::Registered> {
        assert_eq!(*wallet, seller_wallet());
        // Its block is before every order.
        Some((registration().0, ([0; 32], 0)))
    }
    /// Interfaces §4.1 at the measured parent: ASSIGNMENT signs the Assignment of the checked
    /// co-signature; LEASE_DELIVERED certifies the Delivery for this seller.
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        let mut r = Reader::new(&request).ok()?;
        let mut o = r.obj().ok()?;
        // Security Protocol S4: LEASE_DELIVERED carries the decision; it is certified at the
        // decision checkpoint.
        if request
            .windows(b"\"LEASE_DELIVERED\"".len())
            .any(|w| w == b"\"LEASE_DELIVERED\"")
        {
            let data = LeaseDelivered::decode(o.key("data").ok()?).ok()?;
            let order: A64 = o.key("destination").ok()?.hex().ok()?;
            let preimage = Preimage {
                kind: sbc3::LEASE_DELIVERED,
                scope: sbc3::scope(&release().network, &order, &seller_wallet()),
                issued_at: data.decision.checkpoint_time,
                digest: data.delivery.sha256(),
                aux: SELLER_ID,
            };
            let certificate = Certificate {
                preimage,
                signature: key(PARENT)
                    .sign(&sandbox_records::crypto::sha256(&preimage.to_bytes()))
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
        let mut d = o.key("data").ok()?.obj().ok()?;
        let assignment_pubkey = d.key("assignment_pubkey").ok()?.hex::<32>().ok()?;
        let assignment_signature = d.key("assignment_signature").ok()?.hex::<64>().ok()?;
        let boot = Boot::decode(d.key("boot").ok()?).ok()?;
        let challenge = d.key("challenge").ok()?.hex::<32>().ok()?;
        let decision = Decision::decode(d.key("decision").ok()?).ok()?;
        let _ = d.key("lease_nonce").ok()?.hex::<32>().ok()?;
        OrderInitV2::decode(d.key("order_init").ok()?).ok()?;
        let parent_addresses = d.key("parent_addresses").ok()?.array(Reader::string).ok()?;
        let salt = d.key("salt").ok()?.hex().ok()?;
        d.end().ok()?;
        let lease: A64 = o.key("destination").ok()?.hex().ok()?;
        let assignment = Assignment {
            network: release().network,
            allocation: boot.placement.sha256(),
            boot_sha256: boot.sha256(),
            lease,
            terms_sha256: decision.terms_sha256,
            challenge,
            seller_wallet: seller_wallet(),
            parent_addresses_sha256: sandbox_records::parent_addresses_sha256(
                &parent_addresses,
                &salt,
            ),
        };
        ed25519_dalek::VerifyingKey::from_bytes(&assignment_pubkey)
            .ok()?
            .verify(
                &assignment.sha256(),
                &ed25519_dalek::Signature::from_bytes(&assignment_signature),
            )
            .ok()?;
        let signature = key(PARENT).sign(&assignment.sha256()).to_bytes();
        Some(format!("{{\"signature\":\"{}\"}}", hex::encode(signature)).into_bytes())
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(self.now_s())
    }
    fn now_s(&self) -> u64 {
        now_s()
    }
    fn block_production(&self) -> Duration {
        BLOCK
    }
}

/// The supervisors' verified chain reading.
#[async_trait]
impl Chain for Ledger {
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        let state = self.state();
        if state.deliveries.contains_key(lease) {
            return None;
        }
        let order = state.orders.iter().find(|o| o.order == *lease)?;
        Some(PendingOrder {
            payer: order.payer,
            terms: order.terms.clone(),
            chain_time_s: now_s(),
        })
    }
    async fn parent(&self, seller_wallet_: &A64) -> Option<Parent> {
        (*seller_wallet_ == seller_wallet()).then(|| Parent {
            key: registration().miner_pubkey(),
            identity_sha256: registration().identity_sha256(),
        })
    }
    async fn delivery(&self, lease: &A64) -> Option<CommittedDelivery> {
        self.state().deliveries.get(lease).map(|(w, ..)| w.clone())
    }
}

/// GOSH Sandbox §§2-5: each independently funded order reaches W4 delivery through the same
/// seller, runs a workload over its own verified TLS session, and closes and releases the slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_independent_orders_deliver_run_and_release_the_same_seller_slot() {
    // The double binds each daughter's envd socket in a new temporary directory; a deep
    // temporary directory, as a CI runner's, must not stop the provisioning (`SUN_LEN`). This is
    // the only test of this binary, so it alone reads the changed variable.
    let deep = tempfile::tempdir().unwrap();
    let long = deep.path().join("d".repeat(120));
    std::fs::create_dir(&long).unwrap();
    std::env::set_var("TMPDIR", &long);
    let (delivered, mut on_delivery) = watch::channel(None);
    let ledger = Arc::new(Ledger {
        assignments: Assignments::default(),
        state: Mutex::default(),
        delivered,
    });
    let hosting = Arc::new(
        SupervisorHosting::new(
            Daughters {
                release: release(),
                release_id: RELEASE_ID,
                profile: profile(),
                artifacts: artifacts(),
                csp_id: synthetic::CSP_ID.as_bytes().to_vec(),
                hosting_profile_sha256: [0x9d; 32],
                assignment_key: key(DIRECT),
                parent: key(SELLER),
            },
            ledger.clone(),
        )
        .unwrap(),
    );

    // The customer's order of this seller, built and validated by the customer client, and a
    // funded order of the same customer that selects another seller.
    let owner = tee_market_api::Address([0x99; 64]);
    let request = Request {
        funding_wallet: sandbox_records::LeaseFundingWallet {
            owner: owner.0,
            deployment_nonce: [7; 32],
            migrate_boosts: false,
            wallet_id: tee_market_api::wallet_account::multisig_identity(owner, &[7; 32], false),
        },
        customer_pubkey: public(CUSTOMER),
        access_key: public(ACCESS),
        profile: profile(),
        seconds: 3_600,
        price_per_second: 5,
        native_fees: 7,
        features: Features::default(),
        seller_wallet: seller_wallet(),
        inference: None,
        nonce: [9; 32],
    };
    let order = prepare(&release(), &request).unwrap();
    let other = prepare(
        &release(),
        &Request {
            seller_wallet: [0x52; 64],
            nonce: [8; 32],
            ..request.clone()
        },
    )
    .unwrap();
    let second_customer = 3;
    let second_access = 4;
    let second = prepare(
        &release(),
        &Request {
            customer_pubkey: public(second_customer),
            access_key: public(second_access),
            nonce: [7; 32],
            ..request
        },
    )
    .unwrap();
    assert_ne!(order.address, second.address);
    ledger.state().orders.push(other.verified());
    ledger.state().orders.push(order.verified());

    // The seller program's production Sandbox run.
    let lifecycle = Lifecycle::new(Inputs {
        release: release(),
        manifest: DaughterManifest::from_canonical(&manifest()).unwrap(),
        seller_wallet: seller_wallet(),
        seller_wallet_id: SELLER_ID,
        seller_operational_key: public(SELLER),
        parent_addresses: Vec::new(),
        wallet_init_funding: 1_010 + tee_market_api::WALLET_BOOSTS_FUNDING,
        storage: sandbox::StorageFunding {
            attachment: 1_000_000_000,
            interval_s: 864_000,
        },
    });
    let mut seller = {
        let (ledger, hosting) = (ledger.clone(), hosting.clone());
        tokio::spawn(async move {
            sandbox_run::run(lifecycle, &*ledger, &*hosting, &Unchanged).await;
        })
    };
    let mut previous_spki = None;
    for (order, access) in [(&order, ACCESS), (&second, second_access)] {
        if order.address == second.address {
            ledger.state().orders.push(order.verified());
        }
        tokio::select! {
            delivered = on_delivery.wait_for(|d| *d == Some(order.address)) => { delivered.unwrap(); }
            _ = &mut seller => panic!("the seller's Sandbox run stopped before the delivery"),
        }
        let (endpoint, spki) = use_order(&ledger, &hosting, order, access).await;
        assert_ne!(Some(spki), previous_spki);
        previous_spki = Some(spki);

        ledger.close(order.address);
        // M 3.1: the seller program reads a running rental every 5 s.
        tokio::time::timeout(tee_seller::network::IDLE_VIEW + BLOCK * 10, async {
            while hosting.count() != 0 {
                tokio::time::sleep(BLOCK).await;
            }
        })
        .await
        .expect("the seller releases the daughter after the Order closes");
        assert!(hosting.open(&endpoint, &key(access)).await.is_none());
    }
    assert!(!ledger.state().deliveries.contains_key(&other.address));
    assert_eq!(ledger.state().sent, ["sandbox.invoice", "sandbox.invoice"],);
    seller.abort();
}

async fn use_order(
    ledger: &Ledger,
    hosting: &SupervisorHosting,
    order: &Prepared,
    access_key: u8,
) -> (Origin, [u8; 32]) {
    let (committed, facts, opening) = ledger.state().deliveries[&order.address].clone();
    let sealed = committed.delivery.manifest.endpoint;
    let access = key(access_key);
    let at = address::open(&access, address::SESSION, &order.address, &sealed).unwrap();
    let endpoint = Origin(at.ip(), at.port());
    assert_eq!(
        hosting.count(),
        1,
        "one daughter, for the order of this seller"
    );
    assert_eq!(
        hosting.lease(&endpoint).unwrap().assigned_lease(),
        Some(order.address)
    );

    // The customer: a fresh TLS connection to the opened address, the live Session on it and
    // the session for the signed Access.
    let customer = CustomerDelivery {
        payer: order.payer,
        delivered: facts,
        delivery: committed.delivery.clone(),
        delivery_bytes: opening,
        carrier: committed.carrier,
        registration: registration(),
    };
    let mut exchange = hosting.open(&endpoint, &key(access_key)).await.unwrap();
    let spki = exchange.spki_sha256();
    assert_eq!(spki, committed.delivery.manifest.tls_spki_sha256);
    let json = [("content-type", "application/json".to_owned())];
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    let (status, body) = call(
        &mut exchange,
        http::Method::POST,
        "/v1/sandbox/attest",
        &json,
        session::attest_request(&customer, &challenge),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    let live = session::attest_response(&body, &challenge).unwrap();
    let scope = Scope {
        lease: order.address,
        delivery_sha256: committed.delivery.sha256(),
    };
    let (status, body) = call(
        &mut exchange,
        http::Method::POST,
        "/v1/sandbox/session",
        &json,
        scope.to_canonical(),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let offer = session::offer(&body).unwrap();
    // Extensions X12.1: the original evidence the session response names, read on the same
    // connection.
    let openings = session::read_openings(&mut exchange, &customer, &scope, &offer, &live)
        .await
        .unwrap();
    let access = session::check_offer(
        &customer,
        &scope,
        &offer,
        &openings,
        &live,
        &spki,
        &appraiser(),
        &[&appraiser()],
        None,
    )
    .expect("the delivery, its evidence and the live Session verify for the actual key");
    let signature = key(access_key).sign(&access.sha256()).to_bytes();
    let (status, body) = call(
        &mut exchange,
        http::Method::POST,
        "/v1/sandbox/session",
        &json,
        session::submit_request(&scope, &access, &signature),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let (token, _) = session::token(&body, false).unwrap();
    assert_eq!(hosting.workload(&endpoint).unwrap().starts(), 1);

    // A workload in the daughter over the same connection.
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let outcome = envd::run(
        &mut exchange,
        &token,
        None,
        "printf sandbox-workload",
        &BTreeMap::new(),
        None,
        &mut Output {
            stdout: &mut |b| stdout.extend_from_slice(b),
            stderr: &mut |b| stderr.extend_from_slice(b),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            outcome,
            Run::Finished {
                exit_code: 0,
                exited: true,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(stdout, b"sandbox-workload");

    // Software of the customer's own choice, installed in the workload with ordinary files and
    // commands and run there: no field of the order names it.
    let dir = tempfile::tempdir().unwrap();
    let envs = BTreeMap::from([(
        "TOOL_DIR".to_owned(),
        dir.path().to_str().unwrap().to_owned(),
    )]);
    let install = "printf '#!/bin/sh\\necho installed-tool\\n' > \"$TOOL_DIR/tool\" \
                   && /bin/chmod +x \"$TOOL_DIR/tool\" && \"$TOOL_DIR/tool\"";
    let mut stdout = Vec::new();
    let outcome = envd::run(
        &mut exchange,
        &token,
        None,
        install,
        &envs,
        None,
        &mut Output {
            stdout: &mut |b| stdout.extend_from_slice(b),
            stderr: &mut |b| stderr.extend_from_slice(b),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(outcome, Run::Finished { exit_code: 0, .. }),
        "{outcome:?}"
    );
    assert_eq!(stdout, b"installed-tool\n");
    assert!(!String::from_utf8(order.init_bytes.clone())
        .unwrap()
        .contains("module"));
    (endpoint, spki)
}
