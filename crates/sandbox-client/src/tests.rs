//! The customer client against a proven chain double and a supervisor double that holds the
//! daughter's keys (GOSH Sandbox §§2, 4-5; Interfaces §§4.2-4.4, 5).

use crate::connection::{Connector, Exchange};
use crate::envd::{envelope, Outcome, Output};
use crate::lifecycle::{
    observe, observe_lease, verified_delivery, verified_delivery_of, Lifecycle,
};
use crate::order::{prepare, Features, Prepared, Request};
use crate::sandbox::{Chain, Client, OUTDATED, RELEASE};
use crate::session;
use crate::Error;
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::canon::{self, obj, Origin, Reader};
use sandbox_records::crypto::sha256;
use sandbox_records::sbc3::{self, Certificate, Preimage, Registration};
use sandbox_records::{
    Access, AppraisalView, Artifacts, Assignment, AttestationOpening, Boot, BootKey, Checkpoint,
    Delivery, DeliveryEvidence, InferencePolicy, NetworkRelease, Placement, PolicyOpening, Profile,
    Record, Rekey, RekeyAuthorization, RekeyEvidence, RekeyOpening, Scope, Session,
    SessionInference, TermsInference, A64,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tee_miner_verifier as verifier;
use tee_seller::address;
use tee_seller::avm_events::{Event, EventField};
use tee_seller::sandbox::{Closed, Outcome as Submission};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

const CUSTOMER: u8 = 1;
/// The operational key of the customer's Wallet, which pays. The order has its own key, `CUSTOMER`.
const WALLET: u8 = 0x5e;
const ACCESS: u8 = 2;
const ACCOUNTING: u8 = 3;
const PARENT: u8 = 0x31;
const DIRECT: u8 = 0x41;
const SELLER: u8 = 0x61;
const SELLER_ID: [u8; 32] = [0x76; 32];
const RELEASE_ID: [u8; 32] = [6; 32];
const SPKI: [u8; 32] = [13; 32];
const ENDS_AT: u64 = 4_000_000_000;

fn changed_package(release: &NetworkRelease, index: usize) -> sandbox_records::sbc3::Vector {
    let mut init = release.market_package_vector.to_vec();
    init[index] ^= 1;
    sandbox_records::sbc3::Vector::parse(&init).unwrap()
}

fn release() -> NetworkRelease {
    let order = tee_market_api::k1::selected_code(&[0x97; 32], &[6; 32], &[7; 32]);
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: order.package_id,
        order_selected_code_id: order.selected_code_id,
        order_code_hash: order.wasm_hash,
        order_descriptor_hash: order.descriptor_hash,
    }
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn funding_wallet() -> sandbox_records::LeaseFundingWallet {
    fx::funding_wallet()
}
fn request() -> Request {
    Request {
        funding_wallet: funding_wallet(),
        customer_pubkey: public(CUSTOMER),
        access_key: public(ACCESS),
        profile: profile(),
        seconds: 60,
        price_per_second: 5,
        native_fees: tee_seller::sandbox::order_fees(),
        features: Features::default(),
        seller_wallet: seller_wallet(),
        inference: None,
        nonce: [9; 32],
    }
}

/// The customer's X25519 recovery secret of the tests.
const RECOVERY_SECRET: [u8; 32] = [0x5a; 32];

fn recovery_key() -> [u8; 32] {
    use hpke::{kem::X25519HkdfSha256, Deserializable, Kem, Serializable};
    let secret = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&RECOVERY_SECRET).unwrap();
    <X25519HkdfSha256 as Kem>::sk_to_pk(&secret)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap()
}

/// A native inference request: the recovery key and the immutable policy (Interfaces §2).
fn inference_request() -> Request {
    Request {
        features: Features {
            inference: true,
            ..Features::default()
        },
        inference: Some(TermsInference {
            recovery_key: recovery_key(),
            inference_policy: InferencePolicy {
                models: vec!["llama-3.1-8b-instant".into()],
                providers: vec!["https://api.groq.com/openai/v1".into()],
                max_input_price: 50,
                max_cached_price: 25,
                max_output_price: 80,
                max_total_spend: 1_000_000,
                max_tokens_per_request: 4096,
                secure_required: false,
                receipt_required: false,
            },
        }),
        ..request()
    }
}

fn prepared() -> Prepared {
    prepare(&release(), &request()).unwrap()
}

fn customer_wallet() -> A64 {
    let r = release();
    sbc3::wallet(
        &r.network,
        &r.market_package_vector,
        &funding_wallet().wallet_id,
    )
    .unwrap()
}

fn seller_wallet() -> A64 {
    let r = release();
    sbc3::wallet(&r.network, &r.market_package_vector, &SELLER_ID).unwrap()
}

fn field(name: &str, kind: &str, value: &str) -> EventField {
    EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value.into()),
    }
}

fn event(order: &A64, name: &str, topics: Vec<String>, fields: Vec<EventField>) -> Event {
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "aa".repeat(32),
        lt: "7".into(),
        time: synthetic::NOW,
        seq: 1,
        kind: "EXTERNAL".into(),
        // The class the order contract emits: BLAKE3 of the name for order_created (§2),
        // `common::EVENT_CLASS` for its other events.
        event_class: if name == tee_seller::sandbox::ORDER_CREATED {
            tee_seller::method_id(name).to_string()
        } else {
            "1300".into()
        },
        event_name: name.into(),
        topics,
        fields,
        parts: Vec::new(),
    }
}

/// The events of the transaction that creates `order`: its deploy and its `tee.sandbox.order_created`.
fn created(order: &Prepared) -> Vec<Event> {
    let init = &order.init_bytes;
    let order = order.verified();
    let (_, events) = fx::sandbox_order(&release(), &order.terms, &order.nonce, 0x55);
    let mut rows = events.to_vec();
    for e in &mut rows {
        e.src_dapp_id = hex::encode(&order.order[..32]);
        e.src_account = hex::encode(&order.order[32..]);
        e.topics[0] = hex::encode(order.order);
        for f in &mut e.fields {
            if f.name == "init_data_hash" {
                f.value = Some(hex::encode(order.init_hash));
            }
        }
    }
    rows[1].parts.clear();
    fx::numbered(&mut rows[1], "tee.sandbox.order_init", init, &[]);
    rows.push(event(
        &order.order,
        tee_seller::sandbox::ORDER_FUNDED,
        vec![hex::encode(order.order)],
        vec![
            field(
                "payer",
                "address",
                &format!(
                    "{}:{}",
                    hex::encode(&order.payer[..32]),
                    hex::encode(&order.payer[32..])
                ),
            ),
            field("rent", "u128", &order.rent.to_string()),
        ],
    ));
    let mut authority = event(
        &order.payer,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        vec![hex::encode(order.payer)],
        vec![
            field(
                "deployment_nonce",
                "data",
                &hex::encode(order.funding_wallet.deployment_nonce),
            ),
            field("generation", "u64", "1"),
            field("migrate_boosts", "u64", "0"),
            field("operational_key", "data", &hex::encode(public(WALLET))),
            field(
                "owner",
                "address",
                &format!("{}:{}", "99".repeat(32), "99".repeat(32)),
            ),
            field("version", "u64", "1"),
            field(
                "wallet_id",
                "data",
                &hex::encode(order.funding_wallet.wallet_id),
            ),
        ],
    );
    authority.kind = "EXTERNAL".into();
    rows.push(authority);
    let mut events = rows;
    events.iter_mut().for_each(|e| e.time = synthetic::NOW);
    events
}

/// The `avm.account.init` of the K1 wallet `account` of stable ID `key`, the event 4 of the transaction
/// `[0xc1; 32]` in the block `[block; 32]`.
fn install(order: &Prepared, wallet: &A64, key: &[u8; 32]) -> Event {
    let payer = order.payer;
    let id = tee_seller::daughter_chain::session_wallet_id(&payer, &order.address);
    let mut e = event(
        wallet,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        vec![hex::encode(wallet)],
        vec![
            field(
                "deployment_nonce",
                "data",
                &hex::encode(&order.address[..32]),
            ),
            field("generation", "u64", "1"),
            field("migrate_boosts", "u64", "0"),
            field("operational_key", "data", &hex::encode(key)),
            field(
                "owner",
                "address",
                &format!(
                    "{}:{}",
                    hex::encode(&payer[..32]),
                    hex::encode(&payer[32..])
                ),
            ),
            field("version", "u64", "1"),
            field("wallet_id", "data", &hex::encode(id)),
        ],
    );
    e.kind = "INTERNAL".into();
    e.seq = 5;
    e
}
fn wallet_init(account: &A64, key: &[u8; 32], block: u8) -> Event {
    let salt = field("salt", "data", &hex::encode(key));
    let r = release();
    let shared = sbc3::shared(&r.network, &r.market_package_vector).unwrap();
    let package = field("package", "data", &hex::encode(shared.ids.packages.wallet));
    let selected = field("selected_code", "data", &"05".repeat(32));
    let hash = field(
        "init_data_hash",
        "data",
        &hex::encode(sandbox_records::crypto::blake3(
            &tee_market_api::k1::shared_init(&shared),
        )),
    );
    Event {
        block_id: hex::encode([block; 32]),
        tx_hash: hex::encode([0xc1; 32]),
        seq: 4,
        ..event(
            account,
            crate::lifecycle::ACCOUNT_INIT,
            vec![],
            vec![salt, package, selected, hash],
        )
    }
}

fn registration() -> Registration {
    let mut r = [0u8; sbc3::REGISTRATION_LEN];
    r[..32].copy_from_slice(&public(PARENT));
    r[32..64].copy_from_slice(&[0x22; 32]);
    r[105..].copy_from_slice(&u64::MAX.to_le_bytes());
    Registration(r)
}

fn origin() -> Origin {
    Origin::parse("https://203.0.113.7:23456").unwrap()
}

/// The address box of `at` in a Session of `lease` for the access key: one box for one address, as
/// every world of a test is the same delivery.
fn sealed(lease: &A64, at: Origin) -> [u8; address::LEN] {
    static BOXES: Mutex<BTreeMap<(A64, String), [u8; address::LEN]>> = Mutex::new(BTreeMap::new());
    let mut boxes = BOXES.lock().unwrap();
    *boxes.entry((*lease, at.text())).or_insert_with(|| {
        let to = SocketAddr::new(at.0, at.1);
        address::seal(&public(ACCESS), address::SESSION, lease, to).unwrap()
    })
}

#[path = "../../../tests/sandbox/synthetic_daughter.rs"]
mod synthetic;

use tee_seller::method_id;
use tee_seller::sandbox::Closed as SandboxClosed;
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

mod answers;
mod disclosure;
mod interrupted_create;
mod long_lease;
mod reconnect;
mod withheld;

const MINER: [u8; 32] = [0x33; 32];

/// The DaughterManifest opening of RELEASE_ID from the release distribution.
fn manifest() -> Vec<u8> {
    manifest_with(Some(MINER))
}

fn manifest_with(vlek: Option<[u8; 32]>) -> Vec<u8> {
    sandbox_records::DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: RELEASE_ID,
        launch: sandbox_records::Launch::Uki {
            image_sha256: RELEASE_ID,
            measurements: synthetic::measurements(RELEASE_ID),
            vlek_miner_release: vlek,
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
        profiles: vec![sandbox_records::ProfileEntry {
            profile: profile(),
            artifacts: artifacts(),
        }],
    }
    .to_canonical()
}

fn k3() -> A64 {
    tee_seller::daughter_chain::code_store(&release()).unwrap()
}

/// The proved K3 facts that authorize RELEASE_ID: its admission with the manifest digest and the
/// effective V2 CSP entry of its designated VLEK miner release.
fn k3_facts() -> Vec<Event> {
    let mut e = vec![fx::daughter_admitted(
        &k3(),
        &RELEASE_ID,
        &sha256(&manifest()),
        "snp",
        Some(MINER),
    )];
    e.push(fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]));
    e
}

/// The K1 SNP verifier contract of the release and its proved code selection (K4): never
/// upgraded, so its initial selection, the `avm.account.init` of its deploy (Extensions X12).
fn snp_verifier() -> A64 {
    tee_seller::daughter_chain::verifier(&release(), "snp").unwrap()
}

fn initial_selection() -> Event {
    fx::account_init(&snp_verifier(), &[0x5d; 32], &pinned_wasm().1)
}

/// K4: the pinned executable of the SNP verifier, which opens its initial selection, and its code
/// hash.
fn pinned_wasm() -> (Vec<u8>, [u8; 32]) {
    policy_wasm(synthetic::trust(), 0, false)
}

/// K4: an SNP verifier executable whose `tee.policy.v1` record has `policy` as both rules.
fn policy_wasm(
    policy: tee_miner_verifier::VerificationPolicy,
    effective_at: u64,
    critical: bool,
) -> (Vec<u8>, [u8; 32]) {
    let rule = serde_json::to_value(policy).unwrap();
    fx::rules_wasm("snp:*:*", effective_at, critical, rule.clone(), rule)
}

/// Extensions X12: the parent's historical appraisal view of the proved selection and K3 facts.
fn view() -> AppraisalView {
    let at = |e: &Event| tee_seller::daughter_chain::checkpoint(e).unwrap();
    let mut admissions: Vec<Checkpoint> = k3_facts().iter().map(at).collect();
    admissions.sort_by_key(|c| (c.block_id, c.transaction_id, c.event_index));
    admissions.dedup();
    AppraisalView {
        decision_block: [0x5c; 32],
        policies: vec![PolicyOpening {
            verifier: snp_verifier(),
            selection: at(&initial_selection()),
            selected_code_id: [0x5d; 32],
            code_hash: pinned_wasm().1,
            policy_sha256: tee_miner_verifier::policy_hash(&synthetic::trust()).unwrap(),
        }],
        admissions,
    }
}

fn trust() -> session::Trust {
    session::Trust {
        critical_at: 0,
        verifier_wasm: pinned_wasm().0,
    }
}

/// The shared core's daughter appraisal of RELEASE_ID, authorized by the proved K3 facts, with
/// evidence signed under the synthetic test root that only this test policy admits.
fn platform() -> session::DaughterAppraiser {
    session::DaughterAppraiser::authorized(
        &trust(),
        &release(),
        &manifest(),
        &k3_facts(),
        &[initial_selection()],
        synthetic::NOW,
    )
    .unwrap()
}

fn artifacts() -> Artifacts {
    Artifacts {
        rootfs_sha256: [9; 32],
        runsc_sha256: [10; 32],
        enforcement_sha256: [11; 32],
    }
}

fn opening<T: Record + Clone>(record: &T, stage: u8, challenge: [u8; 32]) -> AttestationOpening<T> {
    opening_on(record, stage, challenge, false)
}

/// The opening of a VLEK-signed report, or with `vcek` of a VCEK-signed one: the module route's
/// SNP daughters (GOSH Sandbox §3 table).
fn opening_on<T: Record + Clone>(
    record: &T,
    stage: u8,
    challenge: [u8; 32],
    vcek: bool,
) -> AttestationOpening<T> {
    let data = sbc3::report_data(stage, &challenge, &record.sha256());
    let (evidence, collateral) = if vcek {
        (
            synthetic::vcek_attestation(&data),
            synthetic::vcek_collateral(),
        )
    } else {
        (synthetic::attestation(&data), synthetic::collateral())
    };
    AttestationOpening {
        record: record.clone(),
        challenge,
        evidence,
        collateral: vec![collateral],
    }
}

/// The opening of a report of the chain of `synthetic-kds-crl`, with its revocation list `crl`.
fn listed<T: Record + Clone>(
    record: &T,
    stage: u8,
    challenge: [u8; 32],
    crl: &[u8],
) -> AttestationOpening<T> {
    let data = sbc3::report_data(stage, &challenge, &record.sha256());
    AttestationOpening {
        record: record.clone(),
        challenge,
        evidence: synthetic::listed_attestation(&data),
        collateral: vec![synthetic::listed_collateral(crl)],
    }
}

fn boot(spki: [u8; 32]) -> Boot {
    Boot {
        network: release().network,
        placement: Placement::Vlek {
            hosting_profile_sha256: [0x9d; 32],
            csp_id: synthetic::CSP_ID.as_bytes().to_vec(),
            allocation_id: b"vm-1".to_vec(),
        },
        daughter_release: RELEASE_ID,
        profile: profile(),
        tls_spki_sha256: spki,
        endpoint: origin(),
        nonce: [0x2b; 32],
        key: BootKey::AssignmentPubkey(public(DIRECT)),
    }
}

/// The whole original delivery of the seller: Boot, Assignment, Session, evidence, Delivery.
#[derive(Clone)]
struct World {
    order: Prepared,
    evidence: DeliveryEvidence,
    delivery: Delivery,
    certificate: [u8; sbc3::CERT_LEN],
    /// The replacements that the daughter presents.
    rekeys: Vec<RekeyOpening>,
    /// The chain time of the delivery.
    starts_at: u64,
    /// The revocation list of a daughter on the chain of [`listed`], in its live openings.
    live_list: Option<&'static [u8]>,
}

fn world() -> World {
    world_of(boot(SPKI), &key(DIRECT), None)
}

/// The original delivery of `boot`, co-signed by the original allocation key `allocation`, with
/// the module route's evidence locators `module`.
fn world_of(
    boot: Boot,
    allocation: &SigningKey,
    module: Option<sandbox_records::ModuleEvidence>,
) -> World {
    let order = prepared();
    let vcek = module.is_some();
    let assignment = Assignment {
        network: release().network,
        allocation: boot.placement.sha256(),
        boot_sha256: boot.sha256(),
        lease: order.address,
        terms_sha256: order.terms_sha256,
        challenge: [0x51; 32],
        seller_wallet: seller_wallet(),
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    };
    let manifest = Session {
        network: release().network,
        lease: order.address,
        terms_sha256: order.terms_sha256,
        seller_wallet: seller_wallet(),
        parent_identity_sha256: registration().identity_sha256(),
        daughter_release: RELEASE_ID,
        boot_sha256: boot.sha256(),
        assignment_sha256: assignment.sha256(),
        profile: profile(),
        observed_resources: profile(),
        artifacts: artifacts(),
        accounting_pubkey: public(ACCOUNTING),
        tls_spki_sha256: SPKI,
        endpoint: sealed(&order.address, origin()),
        inference: None,
    };
    let h = assignment.sha256();
    let evidence = DeliveryEvidence {
        buyer_wallet_init: None,
        boot_view: view(),
        session_view: view(),
        boot: opening_on(&boot, sbc3::STAGE_BOOT, [0x52; 32], vcek),
        assignment,
        parent_signature: key(PARENT).sign(&h).to_bytes(),
        assignment_signature: allocation.sign(&h).to_bytes(),
        session: opening_on(&manifest, sbc3::STAGE_SESSION, [0x53; 32], vcek),
        module,
    };
    let delivery = Delivery {
        manifest,
        attestation_challenge: [0x53; 32],
        evidence_sha256: evidence.sha256(),
    };
    let mut w = World {
        order,
        evidence,
        delivery,
        certificate: [0; sbc3::CERT_LEN],
        rekeys: vec![],
        starts_at: synthetic::NOW,
        live_list: None,
    };
    w.sign();
    w
}

impl World {
    fn sign(&mut self) {
        let r = release();
        let preimage = Preimage {
            kind: sbc3::LEASE_DELIVERED,
            scope: sbc3::scope(&r.network, &self.order.address, &seller_wallet()),
            issued_at: 1_000,
            digest: self.delivery.sha256(),
            aux: SELLER_ID,
        };
        let signature = key(PARENT).sign(&sha256(&preimage.to_bytes())).to_bytes();
        self.certificate = Certificate {
            preimage,
            signature,
        }
        .to_bytes();
    }

    fn opening(&self) -> Vec<u8> {
        self.delivery.to_canonical()
    }

    fn carrier(&self) -> [u8; sbc3::CARRIER_LEN] {
        let mut c = [0u8; sbc3::CARRIER_LEN];
        c[..sbc3::REGISTRATION_LEN].copy_from_slice(&registration().0);
        c[121..].copy_from_slice(&self.certificate);
        c
    }

    fn delivered(&self) -> Event {
        let opening = self.opening();
        let carrier = sbc3::Carrier {
            registration: registration(),
            certificate: self.certificate,
            delivery: Some(&opening),
        };
        let (order, rent) = (&self.order.address, self.order.rent);
        let lease = (self.starts_at, ENDS_AT);
        let mut event = fx::sandbox_delivered(order, &seller_wallet(), &carrier, lease, rent, 0x44);
        event.time = synthetic::NOW;
        event
    }

    /// The bill of a close ten seconds after the delivery, or of a pending order.
    fn bill(&self, delivered: bool) -> Closed {
        let rent = self.order.rent;
        if !delivered {
            return Closed {
                closed_at: 3000,
                rent_refund: rent,
                refund: rent,
                ..Closed::default()
            };
        }
        Closed {
            delivered,
            closed_at: self.starts_at + 10,
            starts_at: self.starts_at,
            ends_at: ENDS_AT,
            paid: 50,
            rent_refund: rent - 50,
            refund: rent - 43,
        }
    }

    fn closed(&self, delivered: bool) -> Event {
        fx::sandbox_closed(&self.order.address, &self.bill(delivered), 0x45)
    }

    /// M G11: the customer wallet's `tee.call.failed` of its `sandbox.close` to the order.
    fn close_failed(&self, status: u64, nonce: u64) -> Event {
        let wallet = customer_wallet();
        let a = self.order.address;
        event(
            &wallet,
            tee_seller::sandbox::CALL_FAILED,
            vec![hex::encode(wallet)],
            vec![
                field("nonce", "u64", &nonce.to_string()),
                field("status", "u64", &status.to_string()),
                field(
                    "to",
                    "address",
                    &format!("{}:{}", hex::encode(&a[..32]), hex::encode(&a[32..])),
                ),
            ],
        )
    }

    fn selected(&self) -> crate::lifecycle::VerifiedDelivery {
        let event = self.delivered();
        let delivered = tee_seller::sandbox::lease_delivered(&event, &self.order.address).unwrap();
        verified_delivery(&release(), &self.order, &delivered, &event).unwrap()
    }

    /// X12: the order's acceptance of `opening` through the selected seller's `sandbox.rekey`.
    fn rekeyed(&self, opening: &RekeyOpening) -> Event {
        let a = self.order.address;
        let (record, session) = (&opening.record, &opening.evidence.session.record);
        let mut event = event(
            &a,
            tee_seller::sandbox::REKEY,
            vec![hex::encode(a)],
            vec![
                field("binding_sha256", "data", &hex::encode(record.sha256())),
                field("boot_sha256", "data", &hex::encode(record.boot_sha256)),
                field(
                    "evidence_sha256",
                    "data",
                    &hex::encode(record.evidence_sha256),
                ),
                field("generation", "u64", &record.generation.to_string()),
                field("session_sha256", "data", &hex::encode(session.sha256())),
                field("signature", "data", &hex::encode(opening.signature)),
            ],
        );
        fx::numbered(
            &mut event,
            "tee.sandbox.session",
            &session.to_canonical(),
            &[],
        );
        event
    }

    /// The Session of the binding that the daughter presents as its current one.
    fn session(&self) -> &Session {
        self.rekeys
            .last()
            .map_or(&self.delivery.manifest, |r| &r.evidence.session.record)
    }
}

// ---- §2: preflight before funding ----

#[test]
fn the_order_is_built_and_derived_before_funding() {
    let order = prepared();
    let r = release();
    assert_eq!(order.init.order.network, r.network);
    assert_eq!(order.init.order.terms.customer_pubkey, public(CUSTOMER));
    assert_eq!(
        order.init_hash,
        sandbox_records::crypto::blake3(&order.init_bytes)
    );
    assert_eq!(
        order.address,
        sbc3::order_address(
            &r.order_package,
            &public(CUSTOMER),
            &[9; 32],
            &order.init_hash
        )
    );
    assert_eq!(&order.salt[..13], b"sandbox.order");
    assert_eq!(order.rent, 300);
    let fees = tee_seller::sandbox::order_fees();
    assert_eq!(order.principal, 2_000_000_000 + 300 + fees + 60 * 979);
}

/// GOSH Sandbox §4 "Customer BYOP", Interfaces §2 Terms: the customer's BYOP selection is
/// bound by the committed Terms (and so by terms_sha256); it is off by default, and BYOP
/// together with native inference is refused before funding.
#[test]
fn byop_is_bound_by_terms_and_excludes_inference() {
    let base = prepared();
    assert!(!base.init.order.terms.byop);
    let byop = prepare(
        &release(),
        &Request {
            features: Features {
                byop: true,
                ..Features::default()
            },
            ..request()
        },
    )
    .unwrap();
    assert!(byop.init.order.terms.byop);
    assert!(String::from_utf8(byop.init_bytes.clone())
        .unwrap()
        .contains(r#""byop":true"#));
    assert_eq!(byop.terms_sha256, byop.init.order.terms.sha256());
    assert_ne!(byop.terms_sha256, base.terms_sha256);
    assert_ne!(byop.address, base.address);
    assert_eq!((byop.rent, byop.principal), (base.rent, base.principal));
    let both = Request {
        features: Features {
            byop: true,
            inference: true,
            ..Features::default()
        },
        ..request()
    };
    assert_eq!(prepare(&release(), &both), Err(Error::Invalid));
}

/// GOSH Sandbox §2: the order binds the one seller the customer selects in its Terms, and so in
/// terms_sha256 and the order address; the Terms carry no software-module member.
#[test]
fn the_order_binds_the_one_selected_seller() {
    let p = prepare(&release(), &request()).unwrap();
    assert_eq!(p.init.order.terms.seller_wallet, seller_wallet());
    assert_eq!(p.rent, 60 * 5);
    let other = prepare(
        &release(),
        &Request {
            seller_wallet: [0x52; 64],
            ..request()
        },
    )
    .unwrap();
    assert_ne!(other.terms_sha256, p.terms_sha256);
    assert_ne!(other.address, p.address);
    assert!(!String::from_utf8(p.init_bytes).unwrap().contains("module"));
}

#[test]
fn invalid_requests_are_refused_before_funding_and_covered_is_committed() {
    // Interfaces §2 Terms: recovery_key and inference_policy exactly when inference = true.
    let mut no_policy = inference_request();
    no_policy.inference = None;
    assert_eq!(prepare(&release(), &no_policy), Err(Error::Invalid));
    let mut no_flag = inference_request();
    no_flag.features.inference = false;
    assert_eq!(prepare(&release(), &no_flag), Err(Error::Invalid));
    // Interfaces §2 ReferralPolicy, Extensions X7: a covered inference order commits
    // referral_policy {covered:true} in its Terms and Init.
    let mut covered = inference_request();
    covered.features.covered_referral = true;
    let p = prepare(&release(), &covered).unwrap();
    assert!(p.init.order.terms.referral_policy.covered);
    assert!(String::from_utf8(p.init_bytes.clone())
        .unwrap()
        .contains(r#""referral_policy":{"covered":true}"#));
    assert_ne!(
        p.terms_sha256,
        prepare(&release(), &inference_request())
            .unwrap()
            .terms_sha256
    );
    // Interfaces §2 ReferralPolicy: covered only with native inference.
    let covered = Request {
        features: Features {
            covered_referral: true,
            ..Features::default()
        },
        ..request()
    };
    assert_eq!(prepare(&release(), &covered), Err(Error::Invalid));
    let zero = Request {
        seconds: 0,
        ..request()
    };
    assert_eq!(prepare(&release(), &zero), Err(Error::Invalid));
    let overflow = Request {
        price_per_second: u128::MAX,
        ..request()
    };
    assert_eq!(prepare(&release(), &overflow), Err(Error::Invalid));
    let fees = Request {
        native_fees: u128::MAX,
        ..request()
    };
    assert_eq!(prepare(&release(), &fees), Err(Error::Invalid));
    let bad_key = Request {
        access_key: [0; 32],
        ..request()
    };
    assert_eq!(prepare(&release(), &bad_key), Err(Error::Invalid));
}

// ---- §§2, 4-5, Interfaces §4.3: the delivery from the proven events ----

#[test]
fn the_delivery_is_read_from_the_linked_finalized_transaction() {
    let w = world();
    let events = [created(&w.order), vec![w.delivered()]].concat();
    let Lifecycle::Active(selected) = observe(&release(), &w.order, &events).unwrap() else {
        panic!("not active");
    };
    assert_eq!(selected.delivery, w.delivery);
    assert_eq!(selected.carrier, w.carrier());
    assert_eq!(selected.delivered.seller_wallet, seller_wallet());
    assert_eq!(selected.delivered.ends_at, ENDS_AT);
    assert_eq!(
        observe(&release(), &w.order, &[]).unwrap(),
        Lifecycle::Absent
    );
    assert_eq!(
        observe(&release(), &w.order, &created(&w.order)).unwrap(),
        Lifecycle::Pending
    );
    let closed = observe(
        &release(),
        &w.order,
        &[created(&w.order), vec![w.delivered(), w.closed(true)]].concat(),
    );
    assert!(matches!(
        closed,
        Ok(Lifecycle::Closed {
            selected: Some(_),
            ..
        })
    ));
}

#[test]
fn the_daughter_reads_the_order_at_its_lease_from_the_first_proven_event() {
    let w = world();
    let lease = w.order.address;
    assert_eq!(observe_lease(&release(), &lease, &[]).unwrap(), None);
    let (order, state) = observe_lease(&release(), &lease, &created(&w.order))
        .unwrap()
        .unwrap();
    assert_eq!((order, state), (w.order.verified(), Lifecycle::Pending));
    // The VM's `avm.account.init` of the deploy is the order's first event, the created event its
    // second (§2).
    let init = created(&w.order).swap_remove(0);
    let events = [created(&w.order), vec![w.delivered()]].concat();
    let Some((_, Lifecycle::Active(selected))) =
        observe_lease(&release(), &lease, &events).unwrap()
    else {
        panic!("not active");
    };
    assert_eq!(selected.delivery, w.delivery);
    assert_eq!(observe_lease(&release(), &lease, &[init]).unwrap(), None);
    // Another order's created event, or no created event before the delivery.
    assert!(observe_lease(&release(), &[0x52; 64], &created(&w.order)).is_err());
    assert_eq!(
        observe_lease(&release(), &lease, &[w.delivered()]).unwrap(),
        None
    );
}

#[test]
fn an_arbitrary_event_or_altered_delivery_is_refused() {
    let w = world();
    let refused = |delivered: Event| {
        let events = [created(&w.order), vec![delivered]].concat();
        observe(&release(), &w.order, &events).is_err()
    };
    const CARRIER: &str = "tee.sandbox.delivery_carrier";
    const DELIVERY: &str = "tee.sandbox.delivery";
    // Delivered before created, or a created event of another order.
    assert!(observe(&release(), &w.order, &[w.delivered()]).is_err());
    let other = prepare(
        &release(),
        &Request {
            nonce: [8; 32],
            ..request()
        },
    )
    .unwrap();
    assert!(observe(&release(), &w.order, &created(&other)).is_err());
    // A part of the carrier or of the Delivery is missing.
    for name in [CARRIER, DELIVERY] {
        let mut e = w.delivered();
        let at = e.parts.iter().position(|part| part.event_name == name);
        e.parts.remove(at.unwrap());
        assert!(refused(e), "{name}");
    }
    // The carrier or the Delivery is truncated.
    let carrier = hex::encode(w.carrier());
    let cut = fx::with_field(&w.delivered(), "carrier", &carrier[2..]);
    assert!(refused(cut));
    let opening = w.opening();
    let delivery_of = |opening: &[u8]| {
        let mut e = w.delivered();
        e.parts.retain(|part| part.event_name != DELIVERY);
        fx::numbered(&mut e, DELIVERY, opening, &[]);
        e
    };
    assert!(!refused(delivery_of(&opening)));
    assert!(refused(delivery_of(&opening[..opening.len() - 1])));
    // An altered Delivery byte breaks the digest.
    let mut altered = opening.clone();
    *altered.iter_mut().nth_back(2).unwrap() ^= 1;
    assert!(refused(delivery_of(&altered)));
    // A certificate not signed by the stamped parent.
    let mut altered = w.carrier();
    altered[121 + 140] ^= 1;
    let altered = hex::encode(altered);
    assert!(refused(fx::with_field(&w.delivered(), "carrier", &altered)));
    // A digest other than the event's.
    let mut e = w.delivered();
    e.fields[0].value = Some("0d".repeat(32));
    assert!(refused(e));
    // An aux key whose wallet is not the delivering seller's.
    let mut other = w.clone();
    let mut preimage = Certificate::parse(&other.certificate).unwrap().preimage;
    preimage.aux = public(0x62);
    other.certificate = Certificate {
        preimage,
        signature: key(PARENT).sign(&sha256(&preimage.to_bytes())).to_bytes(),
    }
    .to_bytes();
    assert!(refused(other.delivered()));
    // A Delivery for other terms, signed correctly.
    let mut other = w.clone();
    other.delivery.manifest.terms_sha256 = [0; 32];
    other.sign();
    assert!(refused(other.delivered()));
    // A rent other than the committed one.
    let mut e = w.delivered();
    e.fields[2].value = Some("1".into());
    assert!(refused(e));
    // A complete delivery whose seller is not the one the order's Terms select.
    let e = w.delivered();
    let delivered = tee_seller::sandbox::lease_delivered(&e, &w.order.address).unwrap();
    let mut order = w.order.verified();
    order.terms.seller_wallet = [0x52; 64];
    assert_eq!(
        verified_delivery_of(&release(), &order, &delivered, &e),
        Err(Error::Unverified("delivery opening"))
    );
}

// ---- Interfaces §4.3: the original evidence bundle ----

#[test]
fn the_original_evidence_opens_the_committed_hashes() {
    let w = world();
    let selected = w.selected();
    session::check_evidence(&selected, &w.evidence, &platform(), None).unwrap();
    let mut bad = w.evidence.clone();
    bad.session.challenge = [0; 32];
    assert!(session::check_evidence(&selected, &bad, &platform(), None).is_err());
    let mut bad = w.evidence.clone();
    bad.parent_signature[0] ^= 1;
    assert!(session::check_evidence(&selected, &bad, &platform(), None).is_err());
    let mut bad = w.evidence.clone();
    bad.assignment_signature = key(0x42).sign(&bad.assignment.sha256()).to_bytes();
    assert!(session::check_evidence(&selected, &bad, &platform(), None).is_err());
    let mut bad = w.evidence.clone();
    bad.boot.evidence[0] ^= 1;
    assert!(session::check_evidence(&selected, &bad, &platform(), None).is_err());
    // Extensions X12: a view without the selected verifier policy.
    let mut other = w.clone();
    other.evidence.session_view.policies.clear();
    other.delivery.evidence_sha256 = other.evidence.sha256();
    other.sign();
    assert_eq!(
        session::check_evidence(&other.selected(), &other.evidence, &platform(), None),
        Err(Error::Unverified("appraisal view"))
    );
    // A bundle other than the committed one.
    let mut other = w.clone();
    other.evidence.assignment.challenge = [0x77; 32];
    assert_eq!(
        session::check_evidence(&selected, &other.evidence, &platform(), None),
        Err(Error::Unverified("evidence hash"))
    );
}

// ---- Interfaces §4.4: replacement lineage ----

/// Extensions X12: the RekeyOpening of the candidate openings, authorized by the original stamped
/// parent key and signed by the original accounting key.
fn rekey_of(
    w: &World,
    generation: u64,
    previous: [u8; 32],
    boot: AttestationOpening<Boot>,
    session: AttestationOpening<Session>,
    recheck: Option<Checkpoint>,
) -> RekeyOpening {
    let authorization = RekeyAuthorization {
        network: release().network,
        lease: w.order.address,
        delivery_sha256: w.delivery.sha256(),
        previous_binding_sha256: previous,
        generation,
        candidate_spki_sha256: session.record.tls_spki_sha256,
        boot_challenge: boot.challenge,
        session_challenge: session.challenge,
        boot_sha256: boot.record.sha256(),
        session_sha256: session.record.sha256(),
        boot_view: view(),
        session_view: view(),
        recheck,
    };
    let evidence = RekeyEvidence {
        parent_signature: key(PARENT).sign(&authorization.sha256()).to_bytes(),
        boot,
        session,
        authorization,
    };
    let record = Rekey {
        network: release().network,
        lease: w.order.address,
        delivery_sha256: w.delivery.sha256(),
        previous_binding_sha256: previous,
        generation,
        boot_sha256: evidence.boot.record.sha256(),
        session_sha256: evidence.session.record.sha256(),
        evidence_sha256: evidence.sha256(),
    };
    RekeyOpening {
        signature: key(ACCOUNTING).sign(&record.sha256()).to_bytes(),
        record,
        evidence,
    }
}

fn rekey(w: &World, generation: u64, previous: [u8; 32], spki: [u8; 32]) -> RekeyOpening {
    rekey_at(w, generation, previous, spki, origin())
}

/// [`rekey`] of a daughter that is now at `endpoint`.
fn rekey_at(
    w: &World,
    generation: u64,
    previous: [u8; 32],
    spki: [u8; 32],
    endpoint: Origin,
) -> RekeyOpening {
    let boot = Boot {
        endpoint,
        ..boot(spki)
    };
    let session = Session {
        boot_sha256: boot.sha256(),
        tls_spki_sha256: spki,
        endpoint: sealed(&w.order.address, endpoint),
        ..w.delivery.manifest.clone()
    };
    rekey_of(
        w,
        generation,
        previous,
        opening(&boot, sbc3::STAGE_BOOT, [0x61; 32]),
        opening(&session, sbc3::STAGE_SESSION, [0x62; 32]),
        None,
    )
}

#[test]
fn the_replacement_lineage_names_the_current_binding() {
    let w = world();
    let selected = w.selected();
    let first = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
    let second = rekey(&w, 2, first.record.sha256(), [0x72; 32]);
    let a = platform();
    let current = session::current_binding(
        &selected,
        &w.evidence,
        &[first.clone(), second.clone()],
        &[&a, &a],
        None,
    )
    .unwrap();
    assert_eq!(current.tls_spki_sha256, [0x72; 32]);
    assert_eq!(
        session::current_binding(&selected, &w.evidence, &[], &[], None).unwrap(),
        w.delivery.manifest
    );
    // Skipped generation, wrong predecessor, wrong signer, a changed bound field.
    let check = |chain: &[RekeyOpening]| {
        session::current_binding(&selected, &w.evidence, chain, &[&a], None)
    };
    assert!(check(std::slice::from_ref(&second)).is_err());
    assert!(check(&[rekey(&w, 1, [0; 32], [0x71; 32])]).is_err());
    let mut forged = first.clone();
    forged.signature = key(0x09).sign(&forged.record.sha256()).to_bytes();
    assert!(check(&[forged]).is_err());
    let mut changed = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
    changed.evidence.session.record.accounting_pubkey = public(0x0a);
    assert!(check(&[changed]).is_err());
    // Extensions X12: an authorization not signed by the original stamped parent key, or
    // evidence other than the record commits.
    let mut unauthorized = first.clone();
    unauthorized.evidence.parent_signature = key(0x09)
        .sign(&unauthorized.evidence.authorization.sha256())
        .to_bytes();
    unauthorized.record.evidence_sha256 = unauthorized.evidence.sha256();
    unauthorized.signature = key(ACCOUNTING)
        .sign(&unauthorized.record.sha256())
        .to_bytes();
    assert!(check(&[unauthorized]).is_err());
    let mut uncommitted = first.clone();
    uncommitted.evidence.authorization.boot_challenge = [0x09; 32];
    assert!(check(&[uncommitted]).is_err());
}

// ---- GOSH Sandbox §3, Interfaces §§4.3-4.4: the module route ----

const OPERATOR: [u8; 32] = [0x81; 32];
const ORDERING: u8 = 0x91;

fn module_delivery() -> fx::ModuleDelivery {
    let r = release();
    let (network, vector) = (&r.network, &r.market_package_vector);
    fx::ModuleDelivery {
        release: r,
        ordering_wallet_id: SELLER_ID,
        operator: OPERATOR,
        code_store: k3(),
        nitro: tee_seller::daughter_chain::verifier(&r, "nitro").unwrap(),
        order_contract: sbc3::operator_order(network, vector, &OPERATOR).unwrap(),
        ordering: key(ORDERING),
        ordering_wallet: sbc3::wallet(network, vector, &SELLER_ID).unwrap(),
        module: key(0x92),
        order: 7,
        provider: 2,
        release_id: RELEASE_ID,
        module_release_id: [0x22; 32],
        generation: 3,
        lease: prepared().address,
        seller_wallet_id: SELLER_ID,
        machine_id_sha256: [0x94; 32],
        hw_identity: synthetic::hw_identity(),
        nitro_epoch: 0,
        deployed_at: 1_000,
    }
}

fn module_boot(d: &fx::ModuleDelivery, spki: [u8; 32]) -> Boot {
    Boot {
        placement: Placement::Module {
            hosting_profile_sha256: [0x9d; 32],
            module_operator: OPERATOR,
            order: d.order,
            ordering_wallet: d.ordering_wallet,
            provider: d.provider,
        },
        key: BootKey::MachineIdSha256(d.machine_id_sha256),
        ..boot(spki)
    }
}

/// The module daughter's appraisal: a release without VLEK designation under the VCEK policy.
fn module_platform() -> session::DaughterAppraiser {
    let m = manifest_with(None);
    let admitted = fx::daughter_admitted(&k3(), &RELEASE_ID, &sha256(&m), "snp", None);
    let (verifier_wasm, code_hash) = policy_wasm(synthetic::vcek_trust(), 0, false);
    let trust = session::Trust {
        critical_at: 0,
        verifier_wasm,
    };
    let selection = [fx::account_init(&snp_verifier(), &[0x5d; 32], &code_hash)];
    session::DaughterAppraiser::authorized(
        &trust,
        &release(),
        &m,
        &[admitted],
        &selection,
        synthetic::NOW,
    )
    .unwrap()
}

/// The proved R7, K3 and V12 events of the module delivery of `boot`.
struct ModuleFacts {
    r7: Vec<Event>,
    k3: Vec<Event>,
    nitro: Vec<Event>,
}

impl ModuleFacts {
    fn of(d: &fx::ModuleDelivery, boot: &Boot) -> Self {
        let (r7, k3, nitro) = d.delivered(boot.sha256());
        Self { r7, k3, nitro }
    }

    fn module<'a>(&'a self, r: &'a NetworkRelease, boot: &Boot) -> Option<session::Module<'a>> {
        let chain = session::ModuleChain {
            code_store: &self.k3,
            order_contract: &self.r7,
            nitro: &self.nitro,
        };
        let lineage = tee_seller::daughter_chain::module_lineage(
            r,
            &boot.placement,
            &RELEASE_ID,
            &prepared().address,
            &seller_wallet(),
            &chain,
        )?;
        Some(session::Module {
            release: r,
            lineage,
            chain,
        })
    }
}

fn located(m: &session::Module<'_>) -> sandbox_records::ModuleEvidence {
    sandbox_records::ModuleEvidence {
        certification: m.lineage.certification,
        recording: m.lineage.recording,
        machine: m.lineage.machine,
    }
}

#[test]
fn module_evidence_names_its_k3_certification_r7_recording_and_accepted_answer() {
    let d = module_delivery();
    let boot = module_boot(&d, SPKI);
    let r = release();
    let facts = ModuleFacts::of(&d, &boot);
    let m = facts.module(&r, &boot).unwrap();
    let w = world_of(boot.clone(), &d.ordering, Some(located(&m)));
    let a = module_platform();
    session::check_evidence(&w.selected(), &w.evidence, &a, Some(&m)).unwrap();
    // The module route is never checked without its authenticated lineage.
    assert!(session::check_evidence(&w.selected(), &w.evidence, &a, None).is_err());
    // Locators other than the proved certification, recording and machine.
    let mut moved = located(&m);
    moved.recording = moved.machine;
    let w2 = world_of(boot.clone(), &d.ordering, Some(moved));
    assert_eq!(
        session::check_evidence(&w2.selected(), &w2.evidence, &a, Some(&m)),
        Err(Error::Unverified("module evidence"))
    );
    // Co-signed by another key than the original dedicated ordering-wallet key.
    let w3 = world_of(boot.clone(), &key(DIRECT), Some(located(&m)));
    assert!(session::check_evidence(&w3.selected(), &w3.evidence, &a, Some(&m)).is_err());
    // A delivery on hardware other than that of the accepted answer.
    let foreign = fx::ModuleDelivery {
        hw_identity: [0x9b; 32],
        ..module_delivery()
    };
    let other = ModuleFacts::of(&foreign, &boot);
    let om = other.module(&r, &boot).unwrap();
    let w4 = world_of(boot.clone(), &d.ordering, Some(located(&om)));
    assert_eq!(
        session::check_evidence(&w4.selected(), &w4.evidence, &a, Some(&om)),
        Err(Error::Unverified("module delivery"))
    );
    // The live session runs on the module delivery's current hardware.
    let live = opening_on(&w.delivery.manifest, sbc3::STAGE_SESSION, [0x44; 32], true);
    let placement = &boot.placement;
    session::check_live(&live, &w.delivery.manifest, placement, &SPKI, &a, Some(&m)).unwrap();
    assert!(
        session::check_live(&live, &w.delivery.manifest, placement, &SPKI, &a, Some(&om)).is_err()
    );
}

#[test]
fn a_module_replacement_needs_the_recheck_of_the_original_delivery() {
    let d = module_delivery();
    let boot = module_boot(&d, SPKI);
    let r = release();
    let mut facts = ModuleFacts::of(&d, &boot);
    let original = facts.module(&r, &boot).unwrap().lineage.answer_sha256;
    let w = world_of(
        boot.clone(),
        &d.ordering,
        Some(located(&facts.module(&r, &boot).unwrap())),
    );
    let new_boot = module_boot(&d, [0x71; 32]);
    let answer = d.tda2(1, original, new_boot.sha256());
    facts.nitro.push(d.rechecked(&answer, 14));
    let at = tee_seller::daughter_chain::checkpoint(&facts.nitro[1]).unwrap();
    let rekey_with = |recheck| {
        let session = Session {
            boot_sha256: new_boot.sha256(),
            tls_spki_sha256: [0x71; 32],
            ..w.delivery.manifest.clone()
        };
        rekey_of(
            &w,
            1,
            w.delivery.sha256(),
            opening_on(&new_boot, sbc3::STAGE_BOOT, [0x61; 32], true),
            opening_on(&session, sbc3::STAGE_SESSION, [0x62; 32], true),
            recheck,
        )
    };
    let a = module_platform();
    let m = facts.module(&r, &boot).unwrap();
    let selected = w.selected();
    let current = session::current_binding(
        &selected,
        &w.evidence,
        &[rekey_with(Some(at))],
        &[&a],
        Some(&m),
    )
    .unwrap();
    assert_eq!(current.tls_spki_sha256, [0x71; 32]);
    // No recheck, or a locator that names no proved recheck of this Boot.
    let check =
        |o: RekeyOpening| session::current_binding(&selected, &w.evidence, &[o], &[&a], Some(&m));
    assert!(check(rekey_with(None)).is_err());
    let elsewhere = tee_seller::daughter_chain::checkpoint(&facts.nitro[0]).unwrap();
    assert!(check(rekey_with(Some(elsewhere))).is_err());
    // A recheck on the direct route.
    let dw = world();
    let plain = rekey(&dw, 1, dw.delivery.sha256(), [0x71; 32]);
    let e = plain.evidence;
    let direct = rekey_of(&dw, 1, dw.delivery.sha256(), e.boot, e.session, Some(at));
    let chain = [direct];
    let a = platform();
    let current = session::current_binding(&dw.selected(), &dw.evidence, &chain, &[&a], None);
    assert!(current.is_err());
}

// ---- The full client flow against doubles ----

#[derive(Default)]
struct ChainState {
    overtaken: bool,
    visible: Vec<Event>,
    installs: Vec<tee_seller::WalletCall>,
    funds: Vec<(A64, u128)>,
    deploys: usize,
    closes: usize,
    /// The outcomes of the next deploys; `Accepted` when none is queued.
    deploy_outcomes: Vec<Submission>,
    /// The nonce of the next recorded transfer; the program ends before the transfer goes out; the
    /// transfers that are over.
    nonce: u64,
    dies: bool,
    settled: Vec<u64>,
    /// The SHELL balance of each address and whether its account is initialized.
    balance: BTreeMap<A64, u128>,
    initialized: bool,
    /// The block production time and the order reads; with `delivery_at_read` the delivery
    /// becomes visible only at that read.
    period: std::time::Duration,
    reads: usize,
    delivery_at_read: Option<usize>,
    /// The `after` of each proved read, by account.
    proved_after: Vec<(A64, Option<String>)>,
    /// The K3 row that no Block Manager which answers has now.
    k3_lacks: Option<usize>,
    /// The public key of the customer wallet key; `CUSTOMER`'s when unset.
    wallet: Option<[u8; 32]>,
    /// The status with which the order refuses the customer's close, if it does.
    close_refusal: Option<u64>,
    /// M G11: the refusal names the close's W1 ingress nonce, not its method.
    refusal_nonce: bool,
    /// The customer wallet's `tee.call.failed` rows.
    failures: Vec<Event>,
    /// The queuing node's answer that the funding or the close was not consumed, once it gives
    /// one.
    not_consumed: Option<String>,
    /// The closes' outcome is unknown: their messages are queued and the order shows nothing.
    close_unknown: bool,
    /// The deploys' outcome is unknown: their messages are queued and nothing lands.
    deploy_unknown: bool,
    /// The order and account reads that fail after each funding, deploy or close.
    fail_after_send: usize,
    failing_reads: usize,
    /// The balance below which the order refuses its close, and whether the wallet cannot pay.
    close_needs: u128,
    poor: bool,
    /// The requests so far, and those of them that get no answer: a top-up then never runs.
    asked: usize,
    lost: std::ops::Range<usize>,

    /// The K3 contract for which the link is configured; that of the release when unset.
    code_store: Option<A64>,
    /// The hashes of the order's code and descriptor files; those of the release when unset.
    order_code: Option<([u8; 32], [u8; 32])>,
    /// The time of the newest block, seconds; the synthetic evidence's time when unset.
    block_time: Option<u64>,
    /// The refusals of the next rent payments.
    rent_failures: Vec<Event>,
    /// Proved K3 facts and SNP verifier events beyond the admission and the selection.
    k3_more: Vec<Event>,
    verifier_more: Vec<Event>,
    /// The module route's K3 facts in place of the direct route's, and the events of its other
    /// contracts.
    module_k3: Option<Vec<Event>>,
    module_more: Vec<(A64, Vec<Event>)>,
}

impl ChainState {
    fn unanswered(&mut self) -> crate::Result<()> {
        self.asked += 1;
        if self.lost.contains(&self.asked) {
            return Err(Error::Transport("no answer".into()));
        }
        Ok(())
    }
}

struct FakeChain {
    world: World,
    fund: Submission,
    state: Mutex<ChainState>,
}

#[async_trait]
impl Chain for Arc<FakeChain> {
    fn code_store(&self) -> A64 {
        self.state.lock().unwrap().code_store.unwrap_or(k3())
    }
    fn order_code(&self) -> crate::Result<([u8; 32], [u8; 32])> {
        let r = release();
        let code = self.state.lock().unwrap().order_code;
        Ok(code.unwrap_or((r.order_code_hash, r.order_descriptor_hash)))
    }
    fn order_fees(&self) -> u128 {
        tee_seller::sandbox::order_fees()
    }

    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>) {
        let mut s = self.state.lock().unwrap();
        s.funds.push((*to, value));
        s.failing_reads = s.fail_after_send;
        if self.fund == Submission::Accepted {
            *s.balance.entry(*to).or_default() += value;
        }
        let queued = (self.fund == Submission::Unknown).then(|| ("node".into(), "hash".into()));
        (self.fund, queued)
    }
    async fn install_recorded(
        &self,
        call: tee_seller::WalletCall,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        record(self.state.lock().unwrap().nonce).unwrap();
        self.state.lock().unwrap().installs.push(call);
        Submission::Unknown
    }
    async fn fund_recorded(
        &self,
        to: &A64,
        value: u128,
        record: &mut (dyn FnMut(u64) -> std::result::Result<(), String> + Send),
    ) -> Submission {
        let (nonce, dies) = {
            let s = self.state.lock().unwrap();
            (s.nonce, s.dies)
        };
        record(nonce).unwrap();
        if self.state.lock().unwrap().unanswered().is_err() {
            self.state.lock().unwrap().settled.push(nonce);
            return Submission::Unknown;
        }
        if dies {
            return Submission::Unknown;
        }
        self.fund(to, value).await.0
    }
    async fn never_ran(&self, _: &A64) -> bool {
        self.state.lock().unwrap().overtaken
    }
    async fn settled(&self, _to: &A64, nonce: u64) -> bool {
        let mut s = self.state.lock().unwrap();
        s.unanswered().is_ok() && s.settled.contains(&nonce)
    }
    async fn can_open(&self, _principal: u128) -> bool {
        !self.state.lock().unwrap().poor
    }

    async fn message_status(&self, node: &str, message_hash: &str) -> Option<String> {
        assert_eq!((node, message_hash), ("node", "hash"));
        self.state.lock().unwrap().not_consumed.clone()
    }
    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>) {
        let mut s = self.state.lock().unwrap();
        s.deploys += 1;
        s.failing_reads = s.fail_after_send;
        if s.deploy_unknown {
            return (Submission::Unknown, Some(("node".into(), "hash".into())));
        }
        if !s.deploy_outcomes.is_empty() && s.deploy_outcomes.remove(0) != Submission::Accepted {
            return (Submission::Refused, None);
        }
        s.initialized = true;
        s.visible.extend(created(order).into_iter().take(2));
        (Submission::Accepted, None)
    }
    async fn pay_rent(
        &self,
        order: &Prepared,
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        let mut s = self.state.lock().unwrap();
        assert_eq!(order.payer, customer_wallet());
        if let Some(failed) = s.rent_failures.pop() {
            s.failures.push(failed);
            return (Submission::Accepted, Some(0), None);
        }
        s.visible.push(created(order)[2].clone());
        if s.delivery_at_read.is_none() {
            s.visible.push(self.world.delivered());
        }
        (Submission::Accepted, Some(0), None)
    }
    async fn close(&self, _order: &A64) -> (Submission, Option<u64>, Option<(String, String)>) {
        let mut s = self.state.lock().unwrap();
        s.closes += 1;
        let nonce = s.closes as u64;
        s.failing_reads = s.fail_after_send;
        if s.close_unknown {
            return (
                Submission::Unknown,
                Some(nonce),
                Some(("node".into(), "hash".into())),
            );
        }
        // The wallet consumes the external; the order's refusal comes back as G11.
        let short = s.balance.get(_order).copied().unwrap_or(0) < s.close_needs;
        let refusal = s.close_refusal.or(short.then_some(1007));
        let delivered = "tee.sandbox.lease_delivered";
        let delivered = s.visible.iter().any(|e| e.event_name == delivered);
        match (refusal, s.refusal_nonce) {
            (Some(status), false) => s.failures.push(self.world.close_failed(status, nonce)),
            (Some(status), true) => {
                // Another call's refusal first: it is not this close's outcome.
                s.failures
                    .push(self.world.close_failed(status + 1, nonce + 100));
                s.failures.push(self.world.close_failed(status, nonce));
            }
            (None, _) => s.visible.push(self.world.closed(delivered)),
        }
        (Submission::Accepted, Some(nonce), None)
    }
    async fn events(
        &self,
        _order: &A64,
        after: Option<String>,
    ) -> crate::Result<(Vec<Event>, Option<String>)> {
        let mut s = self.state.lock().unwrap();
        s.unanswered()?;
        if s.failing_reads > 0 {
            s.failing_reads -= 1;
            return Err(Error::Transport("unreachable".into()));
        }
        s.reads += 1;
        if s.delivery_at_read == Some(s.reads) {
            s.visible.push(self.world.delivered());
        }
        let from: usize = after.map_or(0, |a| a.parse().unwrap());
        Ok((
            s.visible[from..].to_vec(),
            Some(s.visible.len().to_string()),
        ))
    }
    async fn account_events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> crate::Result<(Vec<Event>, Option<String>)> {
        {
            let mut s = self.state.lock().unwrap();
            s.unanswered()?;
            s.proved_after.push((*account, after.clone()));
        }
        // A network read: other tasks of the client run meanwhile.
        tokio::task::yield_now().await;
        let all = if *account == k3() {
            let module = self.state.lock().unwrap().module_k3.clone();
            let mut all = module.unwrap_or_else(k3_facts);
            all.extend(self.state.lock().unwrap().k3_more.clone());
            all
        } else if *account == snp_verifier() {
            let mut all = vec![initial_selection()];
            all.extend(self.state.lock().unwrap().verifier_more.clone());
            all
        } else if *account == customer_wallet() {
            self.state.lock().unwrap().failures.clone()
        } else {
            let s = self.state.lock().unwrap();
            let of = s.module_more.iter().find(|(a, _)| a == account);
            of.map(|(_, rows)| rows.clone()).unwrap_or_default()
        };
        // A read names the events of one name, as on a network.
        let all: Vec<_> = all
            .into_iter()
            .filter(|e| name.is_none_or(|n| e.event_name == n))
            .collect();
        let from: usize = after.map_or(0, |a| a.parse().unwrap());
        let lacks = self.state.lock().unwrap().k3_lacks;
        if let Some(at) = lacks.filter(|_| *account == k3()) {
            let there = (from..all.len()).filter(|row| *row != at);
            let rows = there.map(|row| all[row].clone()).collect();
            return Ok((rows, Some(at.to_string())));
        }
        Ok((all[from..].to_vec(), Some(all.len().to_string())))
    }
    async fn account(&self, address: &A64) -> crate::Result<crate::sandbox::Account> {
        use crate::sandbox::Account;
        let mut s = self.state.lock().unwrap();
        s.unanswered()?;
        if s.failing_reads > 0 {
            s.failing_reads -= 1;
            return Err(Error::Transport("unreachable".into()));
        }
        Ok(match s.balance.get(address).copied().unwrap_or(0) {
            shell if s.initialized => Account::Initialized { shell },
            0 => Account::Absent,
            shell => Account::Uninitialized { shell },
        })
    }
    async fn newest_block_time(&self) -> crate::Result<u64> {
        let mut s = self.state.lock().unwrap();
        s.unanswered()?;
        Ok(s.block_time.unwrap_or(synthetic::NOW))
    }
    fn block_production(&self) -> std::time::Duration {
        self.state.lock().unwrap().period
    }
    fn payer_address(&self) -> A64 {
        customer_wallet()
    }
    fn wallet_pubkey(&self) -> crate::Result<[u8; 32]> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .wallet
            .unwrap_or(public(CUSTOMER)))
    }
}

/// What the supervisor double saw.
/// Method, path, headers and body of one request.
type Sent = (String, String, Vec<(&'static str, String)>, Vec<u8>);
/// The envd answers by path.
type Answers = BTreeMap<String, Option<(u16, Vec<u8>)>>;
type Doubles = (
    Client<Arc<FakeChain>>,
    Arc<FakeChain>,
    Arc<Mutex<Seen>>,
    Arc<Opens>,
);

#[derive(Default)]
struct Seen {
    requests: Vec<Sent>,
    access_challenge: Option<[u8; 32]>,
    live: Option<AttestationOpening<Session>>,
    /// The next body of the original evidence is cut in transit.
    cut_evidence: bool,
    /// The recovery capsule of an inference order, given with the token.
    capsule: Option<[u8; sbc3::CAPSULE_LEN]>,
}

/// The daughter supervisor double, holding the original evidence and the daughter's live key.
struct Supervisor {
    world: World,
    spki: [u8; 32],
    /// The access token this connection gives.
    token: [u8; 32],
    seen: Arc<Mutex<Seen>>,
    /// The envd answers by path: (status, body), or `None` to cut the connection.
    envd: Answers,
}

fn json_object(write: impl FnOnce(&mut canon::ObjWriter<'_>)) -> Vec<u8> {
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    write(&mut w);
    w.end();
    o
}

impl Supervisor {
    fn answer(&mut self, path: &str, body: &[u8]) -> Option<(u16, Vec<u8>)> {
        let mut seen = self.seen.lock().unwrap();
        match path {
            "/v1/sandbox/attest" => {
                let mut r = Reader::new(body).unwrap();
                let mut o = r.obj().unwrap();
                let challenge: [u8; 32] = o.key("challenge").unwrap().hex().unwrap();
                let session = self.world.session();
                let vcek = self.world.evidence.module.is_some();
                let stage = sbc3::STAGE_SESSION;
                let live = match self.world.live_list {
                    Some(crl) => listed(session, stage, challenge, crl),
                    None => opening_on(session, stage, challenge, vcek),
                };
                seen.live = Some(live.clone());
                Some((
                    200,
                    json_object(|w| {
                        canon::hex(w.key("challenge"), &live.challenge);
                        canon::array(w.key("collateral"), &live.collateral, |o, c| {
                            canon::hex(o, c)
                        });
                        canon::hex(w.key("evidence"), &live.evidence);
                        live.record.encode(w.key("record"));
                    }),
                ))
            }
            "/v1/sandbox/session" => {
                if let Ok(scope) = Scope::from_canonical(body) {
                    let access = Access {
                        network: release().network,
                        lease: scope.lease,
                        request_sha256: scope.sha256(),
                        tls_spki_sha256: self.world.session().tls_spki_sha256,
                        challenge: [0x99; 32],
                    };
                    seen.access_challenge = Some(access.challenge);
                    let live = seen.live.clone().unwrap();
                    let w = &self.world;
                    let current = w.rekeys.last();
                    return Some((
                        200,
                        json_object(|o| {
                            access.encode(o.key("access"));
                            canon::hex(o.key("certificate"), &w.carrier());
                            canon::hex(
                                o.key("current_binding_sha256"),
                                &current.map_or_else(|| w.delivery.sha256(), |r| r.record.sha256()),
                            );
                            canon::dec(o.key("current_generation"), w.rekeys.len() as u64);
                            w.delivery.encode(o.key("delivery"));
                            canon::hex(o.key("evidence_sha256"), &w.evidence.sha256());
                            canon::hex(o.key("live_sha256"), &live.sha256());
                        }),
                    ));
                }
                // Extensions X12.1: the reads of the original evidence and of each replacement.
                let scope = Scope {
                    lease: self.world.order.address,
                    delivery_sha256: self.world.delivery.sha256(),
                };
                if body == session::read_request(&scope, "delivery", 0) {
                    return Some((200, self.world.evidence.to_canonical()));
                }
                for (generation, rekey) in (1..).zip(&self.world.rekeys) {
                    if body == session::read_request(&scope, "rekey", generation) {
                        return Some((200, rekey.to_canonical()));
                    }
                }
                let mut r = Reader::new(body).unwrap();
                let mut o = r.obj().unwrap();
                let access = Access::decode(o.key("access").unwrap()).unwrap();
                Scope::decode(o.key("scope").unwrap()).unwrap();
                let signature: [u8; 64] = o.key("signature").unwrap().hex().unwrap();
                let valid = sandbox_records::crypto::verify_strict(
                    &public(ACCESS),
                    &access.sha256(),
                    &signature,
                );
                if !valid || seen.access_challenge.take() != Some(access.challenge) {
                    return Some((401, b"{}".to_vec()));
                }
                Some((
                    200,
                    json_object(|o| {
                        canon::hex(o.key("access_token"), &self.token);
                        if let Some(capsule) = &seen.capsule {
                            canon::hex(o.key("recovery_capsule"), capsule);
                        }
                    }),
                ))
            }
            other => self
                .envd
                .get(other.split('?').next().unwrap())
                .cloned()
                .flatten(),
        }
    }
}

#[async_trait]
impl Exchange for Supervisor {
    fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        self.seen.lock().unwrap().requests.push((
            method.to_string(),
            path.to_owned(),
            headers.to_vec(),
            body.clone(),
        ));
        match self.answer(path, &body) {
            Some((status, answer)) => {
                let mut seen = self.seen.lock().unwrap();
                if seen.cut_evidence && answer == self.world.evidence.to_canonical() {
                    seen.cut_evidence = false;
                    sink(&answer[..answer.len() / 2]);
                    return Err(Error::Transport("cut".into()));
                }
                drop(seen);
                // Stream in small pieces, as a real connection may.
                for chunk in answer.chunks(3) {
                    sink(chunk);
                }
                Ok(status)
            }
            None => Err(Error::Transport("cut".into())),
        }
    }
}

struct Opens {
    world: World,
    seen: Arc<Mutex<Seen>>,
    envd: Answers,
    origins: Mutex<Vec<Origin>>,
    spki: Mutex<[u8; 32]>,
}

#[async_trait]
impl Connector for Opens {
    async fn open(&self, origin: &Origin, _: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        let connection = {
            let mut origins = self.origins.lock().unwrap();
            origins.push(*origin);
            origins.len() as u8
        };
        Ok(Box::new(Supervisor {
            world: self.world.clone(),
            spki: *self.spki.lock().unwrap(),
            token: [0x79 + connection; 32],
            seen: self.seen.clone(),
            envd: self.envd.clone(),
        }))
    }
}

fn process_stream(events: &[serde_json::Value], end: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        out.extend(envelope(
            serde_json::json!({ "event": e }).to_string().as_bytes(),
        ));
    }
    if end {
        let mut tail = vec![0x02];
        tail.extend_from_slice(&2u32.to_be_bytes());
        tail.extend_from_slice(b"{}");
        out.extend(tail);
    }
    out
}

fn client(fund: Submission, envd: Answers) -> Doubles {
    client_of(world(), fund, envd)
}

fn client_of(w: World, fund: Submission, envd: Answers) -> Doubles {
    let chain = Arc::new(FakeChain {
        world: w.clone(),
        fund,
        state: Mutex::default(),
    });
    let seen = Arc::new(Mutex::new(Seen::default()));
    let opens = Arc::new(Opens {
        world: w,
        seen: seen.clone(),
        envd,
        origins: Mutex::default(),
        spki: Mutex::new(SPKI),
    });
    let client = Client {
        nitro_verifier_wasms: Vec::new(),
        chain: chain.clone(),
        release: release(),
        connector: opens.clone(),
        trust: BTreeMap::from([("snp".to_owned(), trust())]),
        manifests: vec![manifest()],
        proved: Default::default(),
    };
    (client, chain, seen, opens)
}

/// The client of `w` on the module route: the proved rows of `facts`, an SNP verifier with the
/// VCEK policy `snp` and a Nitro verifier whose policy has this time of effect and criticality.
fn module_client(
    w: World,
    d: &fx::ModuleDelivery,
    facts: &ModuleFacts,
    snp: tee_miner_verifier::VerificationPolicy,
    (effective_at, critical): (u64, bool),
) -> Doubles {
    let (mut client, chain, seen, opens) = client_of(w, Submission::Accepted, envd_answers());
    let (snp, snp_hash) = policy_wasm(snp, 0, false);
    let (nitro, nitro_hash) = fx::policy_wasm("nitro:*:*", effective_at, critical);
    client.nitro_verifier_wasms = vec![nitro];
    let trust = session::Trust {
        critical_at: 0,
        verifier_wasm: snp,
    };
    client.trust = BTreeMap::from([("snp".to_owned(), trust)]);
    let manifest = manifest_with(None);
    client.manifests = vec![manifest.clone()];
    {
        let mut s = chain.state.lock().unwrap();
        let mut k3_rows = k3_facts();
        k3_rows[0] = fx::daughter_admitted(&k3(), &RELEASE_ID, &sha256(&manifest), "snp", None);
        k3_rows.extend(facts.k3.clone());
        s.module_k3 = Some(k3_rows);
        s.verifier_more = vec![fx::code_selected(&snp_verifier(), &[0x6d; 32], &snp_hash)];
        let mut nitro_rows = vec![fx::account_init(&d.nitro, &[0x5d; 32], &nitro_hash)];
        nitro_rows.extend(facts.nitro.clone());
        s.module_more = vec![(d.order_contract, facts.r7.clone()), (d.nitro, nitro_rows)];
    }
    (client, chain, seen, opens)
}

fn envd_answers() -> Answers {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let mut m = BTreeMap::new();
    m.insert(
        "/process.Process/Start".into(),
        Some((
            200,
            process_stream(
                &[
                    serde_json::json!({ "start": { "pid": 42 } }),
                    serde_json::json!({ "keepalive": {} }),
                    serde_json::json!({ "data": { "stdout": b64(b"hello\n") } }),
                    serde_json::json!({ "data": { "stderr": b64(b"warn\n") } }),
                    serde_json::json!({ "end": { "exitCode": 3, "exited": true, "status": "exit status 3" } }),
                ],
                true,
            ),
        )),
    );
    m.insert(
        "/process.Process/Connect".into(),
        Some((
            200,
            process_stream(&[serde_json::json!({ "start": { "pid": 42 } })], false),
        )),
    );
    m.insert(
        "/process.Process/SendSignal".into(),
        Some((200, b"{}".to_vec())),
    );
    m.insert("/files".into(), Some((200, b"file bytes".to_vec())));
    m.insert(
        "/filesystem.Filesystem/ListDir".into(),
        Some((
            200,
            serde_json::json!({ "entries": [
                { "name": "a.txt", "type": "FILE_TYPE_FILE", "path": "/home/user/a.txt", "size": "10" },
                { "name": "d", "type": "FILE_TYPE_DIRECTORY", "path": "/home/user/d" }
            ]})
            .to_string()
            .into_bytes(),
        )),
    );
    m
}

/// GOSH Sandbox §1 "Separate users": an operation names one workload user through envd's own
/// per-request user, `Authorization: Basic <user>:` for Connect and `username` for `/files`;
/// without one the request names none (E2B's default `user`).
#[tokio::test]
async fn an_operation_names_its_workload_user_through_envds_own_selection() {
    let (client, _chain, seen, _opens) = client(Submission::Accepted, envd_answers());
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let mut sink2 = |_: &[u8]| {};
    sandbox
        .run(
            Some("user3"),
            "codex login --device-auth",
            &BTreeMap::new(),
            None,
            &mut Output {
                stdout: &mut sink,
                stderr: &mut sink2,
            },
        )
        .await
        .unwrap();
    sandbox.list(Some("user1"), "/home/user1").await.unwrap();
    sandbox.read(Some("user2"), "key").await.unwrap();
    sandbox.list(None, "/home/user").await.unwrap();
    let requests = &seen.lock().unwrap().requests;
    let user = |r: &Sent| {
        r.2.iter()
            .filter(|h| h.0 == "authorization")
            .map(|h| h.1.clone())
            .collect::<Vec<_>>()
    };
    let n = requests.len();
    assert_eq!(requests[n - 4].1, "/process.Process/Start");
    assert_eq!(user(&requests[n - 4]), ["Basic dXNlcjM6"]);
    assert_eq!(user(&requests[n - 3]), ["Basic dXNlcjE6"]);
    assert_eq!(requests[n - 2].1, "/files?path=key&username=user2");
    assert!(user(&requests[n - 2]).is_empty());
    assert!(user(&requests[n - 1]).is_empty());
}

/// GOSH Sandbox §2, Interfaces §4: the order that the customer funds holds exactly the network and
/// the complete constructor of the release; another vector or network is another order address.
#[test]
fn the_order_holds_the_exact_network_and_vector_of_the_release() {
    let mut ours = release();
    ours.market_package_vector = core::array::from_fn(|i| i as u8).into();
    let order = prepare(&ours, &request()).unwrap();
    let vector: Vec<u8> = (0..352u16).map(|i| i as u8).collect();
    assert_eq!(order.init.order.market_package_vector[..], vector[..]);
    assert_eq!(order.init.order.network, [1; 32]);
    let mut other = ours;
    other.market_package_vector = changed_package(&other, 351);
    assert_ne!(prepare(&other, &request()).unwrap().address, order.address);
    let mut other = ours;
    other.network[31] ^= 1;
    assert_ne!(prepare(&other, &request()).unwrap().address, order.address);
}

#[tokio::test]
async fn pending_rental_payment_survives_restart() {
    let dir = std::env::temp_dir().join(format!("rental-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let (mut client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepared();
    {
        let mut state = chain.state.lock().unwrap();
        state.initialized = true;
        state.balance.insert(order.address, 7);
    }
    for _ in 0..2 {
        client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.clone());
        client.restore_order(&order).await.unwrap();
        chain.state.lock().unwrap().balance.insert(order.address, 7);
    }
    let due = 2_000_000_000 + HELD;
    let funds = || chain.state.lock().unwrap().funds.clone();
    let set = |balance| {
        let mut state = chain.state.lock().unwrap();
        state.balance.insert(order.address, balance);
    };
    assert_eq!(funds(), [(order.address, due - 7)]);
    // It arrived, and the storage took it again while no client ran. The
    // native transfer has now settled, as a restarted client must check.
    chain.state.lock().unwrap().settled.push(0);
    set(1_000_000_000 + HELD - 1);
    assert_eq!(client.restore_order(&order).await, Ok(true));
    assert_eq!(funds()[1..], [(order.address, 1_000_000_001)]);
    set(1_000_000_000 + HELD);
    assert_eq!(client.restore_order(&order).await, Ok(false));
    assert_eq!(funds().len(), 2);
    std::fs::remove_dir(dir).unwrap();
}

/// G8, P19: a program that ended between its mark and its payment finds out what became of the
/// payment and goes on, without paying twice.
#[tokio::test]
async fn an_interrupted_rental_payment_is_found_and_made() {
    let dir = std::env::temp_dir().join(format!("rental-cut-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let (mut client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepared();
    let marker = dir.join(format!("{}.funding", hex::encode(order.address)));
    let paid = || chain.state.lock().unwrap().funds.len();
    {
        let mut state = chain.state.lock().unwrap();
        state.initialized = true;
        state.balance.insert(order.address, 7);
        (state.nonce, state.dies) = (77, true);
    }
    client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.clone());
    client.restore_order(&order).await.unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "77");
    (
        chain.state.lock().unwrap().nonce,
        chain.state.lock().unwrap().dies,
    ) = (78, false);
    // The program starts again. Its transfer may still run.
    client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.clone());
    client.restore_order(&order).await.unwrap();
    assert_eq!(paid(), 0);
    // It is over and brought nothing.
    chain.state.lock().unwrap().settled.push(77);
    client.restore_order(&order).await.unwrap();
    client.restore_order(&order).await.unwrap();
    assert_eq!(paid(), 1);
    assert!(!marker.exists());
    // An executed payment that was used up before the next look does not hold up another one.
    chain.state.lock().unwrap().balance.insert(order.address, 7);
    client.restore_order(&order).await.unwrap();
    chain.state.lock().unwrap().balance.insert(order.address, 9);
    client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.clone());
    client.restore_order(&order).await.unwrap();
    assert_eq!(paid(), 2);
    chain.state.lock().unwrap().settled.push(78);
    client.restore_order(&order).await.unwrap();
    assert_eq!(paid(), 3);
    client.restore_order(&order).await.unwrap();
    std::fs::remove_dir(dir).unwrap();
}

/// What the order of `prepared` holds for its close: the rent and the funding of two payments.
const HELD: u128 = 300 + 2 * tee_market_api::PAYOUT_FEE;

/// A delivered order (`active`) or a pending one with `balance`.
async fn short_order(active: bool, balance: u128) -> (Client<Arc<FakeChain>>, Arc<FakeChain>) {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepared();
    if active {
        client.create(&request(), &key(ACCESS)).await.unwrap();
    }
    let mut s = chain.state.lock().unwrap();
    if !active {
        s.initialized = true;
        s.visible.extend(created(&order));
    }
    s.period = std::time::Duration::from_secs(1);
    s.funds.clear();
    s.balance.insert(order.address, balance);
    s.close_needs = HELD;
    drop(s);
    (client, chain)
}

/// §5: an order that cannot pay its close is topped up by the customer and closed then; the
/// refused close took nothing from it.
#[tokio::test(start_paused = true)]
async fn an_underfunded_close_is_topped_up_and_sent_again() {
    for (active, closes) in [(true, 1), (false, 2)] {
        let (client, chain) = short_order(active, 300).await;
        let closed = client.kill(&prepared()).await.unwrap();
        assert_eq!(closed.delivered, active);
        let s = chain.state.lock().unwrap();
        let missing = 2_000_000_000 + HELD - 300;
        assert_eq!(s.funds, [(prepared().address, missing)], "{active}");
        assert_eq!(s.closes, closes, "{active}");
    }
}

/// A wallet that cannot pay the top-up sends nothing; its order stays readable and is closed once
/// the wallet can pay.
#[tokio::test(start_paused = true)]
async fn an_empty_wallet_ends_neither_the_order_nor_its_reading() {
    let (client, chain) = short_order(true, 300).await;
    chain.state.lock().unwrap().poor = true;
    let order = prepared();
    assert_eq!(client.get_info(&order).await.unwrap().state, "active");
    let refused = client.kill(&order).await;
    assert_eq!(refused, Err(Error::Failed(1007)));
    assert!(chain.state.lock().unwrap().funds.is_empty());
    chain.state.lock().unwrap().poor = false;
    assert!(client.kill(&order).await.is_ok());
    assert_eq!(chain.state.lock().unwrap().funds.len(), 1);
}

/// No request is guaranteed: with each single request of a close unanswered, and with a long
/// outage, the order is topped up once and closed once.
#[tokio::test(start_paused = true)]
async fn a_close_survives_each_unanswered_request_and_an_outage() {
    for active in [true, false] {
        let mut k = 0;
        loop {
            let (client, chain) = short_order(active, 300).await;
            {
                let mut s = chain.state.lock().unwrap();
                s.asked = 0;
                s.lost = if k == 0 { 1..200 } else { k..k + 1 };
            }
            let closed = rent_on_network::close(&client, &prepared()).await;
            assert_eq!(closed.unwrap().delivered, active, "{active} {k}");
            let s = chain.state.lock().unwrap();
            let paid = s.balance[&prepared().address];
            assert_eq!(paid, 2_000_000_000 + HELD, "{active} {k}");
            assert_eq!(s.closes, if active { 1 } else { 2 }, "{active} {k}");
            if k > s.asked {
                break;
            }
            k += 1;
        }
        assert!(k > 5, "{active}");
    }
}

#[tokio::test]
async fn create_funds_once_verifies_the_delivery_and_obtains_the_token() {
    let (client, chain, seen, opens) = client(Submission::Accepted, envd_answers());
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    {
        let s = chain.state.lock().unwrap();
        assert_eq!(s.funds, vec![(prepared().address, prepared().reserve())]);
        assert_eq!(s.deploys, 1);
    }
    assert_eq!(*opens.origins.lock().unwrap(), vec![origin()]);
    assert_eq!(sandbox.selected.delivered.seller_wallet, seller_wallet());
    // Every private exchange used the one checked connection and the scoped token.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = sandbox
        .run(
            None,
            "echo hello",
            &BTreeMap::new(),
            Some("/home/user"),
            &mut Output {
                stdout: &mut |b| stdout.extend_from_slice(b),
                stderr: &mut |b| stderr.extend_from_slice(b),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Outcome::Finished {
            pid: Some(42),
            exit_code: 3,
            exited: true,
            status: "exit status 3".into(),
            error: None,
        }
    );
    assert_eq!(
        (stdout.as_slice(), stderr.as_slice()),
        (&b"hello\n"[..], &b"warn\n"[..])
    );
    assert_eq!(
        sandbox.read(None, "dir/a b.txt").await.unwrap(),
        b"file bytes"
    );
    let listed = sandbox.list(None, "/home/user").await.unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        (listed[0].kind.as_str(), listed[0].size),
        ("file", Some(10))
    );
    assert_eq!((listed[1].kind.as_str(), listed[1].size), ("dir", Some(0)));
    sandbox.signal(42, true).await.unwrap();
    let requests = &seen.lock().unwrap().requests;
    let paths: Vec<&str> = requests.iter().map(|r| r.1.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v1/sandbox/attest",
            "/v1/sandbox/session",
            // Extensions X12.1: the original evidence read.
            "/v1/sandbox/session",
            "/v1/sandbox/session",
            "/process.Process/Start",
            "/files?path=dir/a%20b.txt",
            "/filesystem.Filesystem/ListDir",
            "/process.Process/SendSignal",
        ]
    );
    let token = ("X-Access-Token", "7a".repeat(32));
    for r in &requests[4..] {
        assert!(r.2.contains(&token), "{}", r.1);
    }
    for r in &requests[..4] {
        assert!(!r.2.iter().any(|h| h.0 == "X-Access-Token"));
    }
    let start = &requests[4];
    assert!(start
        .2
        .contains(&("content-type", "application/connect+json".into())));
    let message: serde_json::Value = serde_json::from_slice(&start.3[5..]).unwrap();
    assert_eq!(
        message,
        serde_json::json!({ "process": { "cmd": "/bin/bash", "args": ["-l", "-c", "echo hello"],
            "envs": {}, "cwd": "/home/user" } })
    );
    let signal: serde_json::Value = serde_json::from_slice(&requests[7].3).unwrap();
    assert_eq!(
        signal,
        serde_json::json!({ "process": { "pid": 42 }, "signal": "SIGNAL_SIGKILL" })
    );
}

/// §2: an unknown funding is never repeated and never fails the creation by itself: the client
/// reads the order address once per block production time and deploys once its native outcome,
/// the funded address, shows; while it does not show, nothing else is sent.
#[tokio::test(start_paused = true)]
async fn an_unknown_funding_waits_for_its_native_outcome_without_repetition() {
    let (client, chain, _, _) = client(Submission::Unknown, envd_answers());
    let period = std::time::Duration::from_secs(2);
    chain.state.lock().unwrap().period = period;
    let principal = prepared().principal;
    let landed = chain.clone();
    let waited = tokio::spawn(async move {
        // Ten block production times with no funded address: still only the one funding.
        tokio::time::sleep(10 * period).await;
        let mut s = landed.state.lock().unwrap();
        let sent = (s.funds.len(), s.deploys);
        let to = s.funds[0].0;
        s.balance.insert(to, principal);
        sent
    });
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    assert_eq!(waited.await.unwrap(), (1, 0));
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 1));
}

/// P19: the queuing node's answer that the unknown funding left its queue without being
/// consumed ends the creation as refused, with nothing deployed or funded again.
#[tokio::test(start_paused = true)]
async fn an_unknown_funding_that_was_not_consumed_is_refused() {
    let (client, chain, _, _) = client(Submission::Unknown, envd_answers());
    {
        let mut s = chain.state.lock().unwrap();
        s.period = std::time::Duration::from_secs(2);
        s.not_consumed = Some("expired".into());
    }
    let error = client.create(&request(), &key(ACCESS)).await.err().unwrap();
    assert_eq!(error, Error::Refused);
    assert_eq!(error.diagnostic_code(), "submission_refused");
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn overtaken_funding_is_released_before_expiry() {
    let (client, chain, _, _) = client(Submission::Unknown, envd_answers());
    chain.state.lock().unwrap().overtaken = true;
    chain.state.lock().unwrap().period = std::time::Duration::from_secs(2);
    let start = tokio::time::Instant::now();
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Transport(
            "the network did not take the message".into()
        ))
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(tee_seller::expire_at(0)));
    assert_eq!(chain.state.lock().unwrap().funds.len(), 1);
}

/// §2: a retry after a refused deploy reconciles the actual balance and account state and
/// deploys the same validated body at the funded address without a second rental principal.
#[tokio::test]
async fn a_retry_never_funds_the_order_address_twice() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().deploy_outcomes = vec![Submission::Refused];
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Refused)
    );
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 2));
}

/// Security Protocol S3: `connect` takes the time of its chain reading, not the local clock; a
/// newest block at or after the paid end refuses the connection while local time is earlier.
#[tokio::test]
async fn a_chain_time_at_the_paid_end_refuses_the_connection() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().block_time = Some(ENDS_AT);
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::State("expired"))
    );
    // An older but otherwise authentic block view must not revive this lease.
    let order = prepare(&release(), &request()).unwrap();
    chain.state.lock().unwrap().block_time = Some(synthetic::NOW);
    assert_eq!(
        client.connect(&order, &key(ACCESS)).await.err(),
        Some(Error::Unverified("regressing chain time"))
    );
}

/// A chain time after every plausible local clock and before the paid end.
const LATE: u64 = 3_600_000_000;
const LATE_CUTOFF: u64 = 3_500_000_000;

/// Security Protocol S3: the daughter release's K3 `retire_at` is reached at the chain time of
/// the reading, while local time is earlier: the appraiser refuses before any secret.
#[tokio::test]
async fn a_release_retired_at_chain_time_is_refused() {
    // Without the retirement the same chain time authorizes the appraisal.
    let (control, chain, _, _) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().block_time = Some(LATE);
    assert_ne!(
        control.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Unverified("daughter release"))
    );
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    {
        let mut s = chain.state.lock().unwrap();
        s.block_time = Some(LATE);
        s.k3_more = vec![fx::daughter_retiring(&k3(), &RELEASE_ID, LATE_CUTOFF)];
    }
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Unverified("daughter release"))
    );
}

/// M U4, K3: from the `retire_at` of the miner release of this program on, at the chain time of the
/// reading, nothing is paid for a new order, and the program says why, also when no daughter release is
/// left. Before that time and for another release it creates the sandbox.
#[tokio::test]
async fn a_program_of_a_retired_release_pays_for_no_order() {
    let own: [u8; 32] = hex::decode(RELEASE).unwrap().try_into().unwrap();
    let (now, daughter) = (synthetic::NOW, |at| {
        fx::daughter_retiring(&k3(), &RELEASE_ID, at)
    });
    let retiring = |release: &[u8; 32], at| fx::miner_retiring(&k3(), release, at);
    for (case, rows, paid) in [
        ("in the past", vec![retiring(&own, now - 1)], 0),
        ("now", vec![retiring(&own, now)], 0),
        (
            "with the daughter",
            vec![retiring(&own, now), daughter(now)],
            0,
        ),
        (
            "earlier than announced",
            vec![retiring(&own, now + 9), retiring(&own, now)],
            0,
        ),
        ("in the future", vec![retiring(&own, now + 1)], 1),
        ("another release", vec![retiring(&[0x34; 32], now - 1)], 1),
    ] {
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        chain.state.lock().unwrap().k3_more = rows;
        let refused = client.create(&request(), &key(ACCESS)).await.err();
        assert_eq!(refused, (paid == 0).then_some(OUTDATED), "{case}");
        let s = chain.state.lock().unwrap();
        assert_eq!((s.funds.len(), s.deploys), (paid, paid), "{case}");
    }
}

/// M U4, U3: an order that is already paid for goes on after the retirement: its deploy, the only way to
/// its money, its sandbox and its close.
#[tokio::test]
async fn a_program_of_a_retired_release_goes_on_with_a_paid_order() {
    let own: [u8; 32] = hex::decode(RELEASE).unwrap().try_into().unwrap();
    let order = prepare(&release(), &request()).unwrap();
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    {
        let mut s = chain.state.lock().unwrap();
        s.k3_more = vec![fx::miner_retiring(&k3(), &own, synthetic::NOW)];
        s.balance.insert(order.address, order.reserve());
    }
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    assert!(client.connect(&order, &key(ACCESS)).await.is_ok());
    assert!(client.kill(&order).await.is_ok());
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys, s.closes), (0, 1, 1));
}

/// Security Protocol S3: a critical change of the platform policy effective at the chain time
/// of the reading, while local time is earlier: the appraiser refuses before any secret. The
/// change is the policy of the current selection, opened with the client's pinned executable.
#[tokio::test]
async fn a_critical_policy_effective_at_chain_time_is_refused() {
    let (mut client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let (wasm, code_hash) = policy_wasm(synthetic::trust(), LATE_CUTOFF, true);
    client.trust.get_mut("snp").unwrap().verifier_wasm = wasm;
    {
        let mut s = chain.state.lock().unwrap();
        s.block_time = Some(LATE);
        s.verifier_more = vec![fx::code_selected(&snp_verifier(), &[0x6d; 32], &code_hash)];
    }
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Unverified("daughter release"))
    );
}

/// K4, GOSH Sandbox S3, §3: on the module route the customer accepts the delivery only while its
/// latest accepted answer carries the epoch that the opened Nitro selections give; a change that is not critical or not yet effective keeps it valid.
#[tokio::test]
async fn a_module_delivery_is_accepted_only_in_the_current_nitro_epoch() {
    let change = synthetic::NOW - 1;
    let cases = [
        (0, (0, false), true, None),
        (0, (change, false), true, None),
        (0, (synthetic::NOW + 1, true), true, None),
        (change, (change, true), true, None),
        (0, (change, true), true, Some("stale Nitro epoch")),
        (0, (0, false), false, Some("Nitro epoch opening")),
    ];
    for (nitro_epoch, (effective_at, critical), opens, refused) in cases {
        let d = fx::ModuleDelivery {
            nitro_epoch,
            ..module_delivery()
        };
        let (boot, r) = (module_boot(&d, SPKI), release());
        let facts = ModuleFacts::of(&d, &boot);
        let m = facts.module(&r, &boot).unwrap();
        let w = world_of(boot.clone(), &d.ordering, Some(located(&m)));
        let nitro = (effective_at, critical);
        let (mut client, ..) = module_client(w, &d, &facts, synthetic::vcek_trust(), nitro);
        if !opens {
            client.nitro_verifier_wasms = vec![client.trust["snp"].verifier_wasm.clone()];
        }
        assert_eq!(
            client.create(&request(), &key(ACCESS)).await.err(),
            refused.map(Error::Unverified),
            "{nitro_epoch} {effective_at} {critical} {opens}"
        );
    }
}

/// §2: an address that already holds less than the principal, or an initialized account that
/// shows no proven order yet, is neither funded nor deployed again.
#[tokio::test]
async fn a_partly_funded_or_initialized_address_is_not_funded() {
    let order = prepare(&release(), &request()).unwrap();
    for partial in [true, false] {
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        {
            let mut s = chain.state.lock().unwrap();
            if partial {
                s.balance.insert(order.address, order.reserve() - 1);
            } else {
                s.initialized = true;
            }
        }
        assert!(matches!(
            client.create(&request(), &key(ACCESS)).await.err(),
            Some(Error::State(_))
        ));
        let s = chain.state.lock().unwrap();
        assert_eq!((s.funds.len(), s.deploys), (0, 0), "{partial}");
    }
}

/// M 3.1: the paid order is read once per block production time while the client waits for the
/// delivery, not back to back and not every 5 s.
#[tokio::test(start_paused = true)]
async fn the_order_is_read_once_per_block_production_time() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let period = std::time::Duration::from_secs(2);
    {
        let mut s = chain.state.lock().unwrap();
        s.period = period;
        s.delivery_at_read = Some(4);
    }
    let start = tokio::time::Instant::now();
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    // One read before funding, three until the delivery and one by `connect`; the client waits
    // a block production time between the reads of one wait, and one for the funding.
    assert_eq!(chain.state.lock().unwrap().reads, 5);
    assert!((2 * period..=3 * period).contains(&start.elapsed()));
}

/// S3: a later connect rereads the full authority scope, not just rows after a cursor.
#[tokio::test]
async fn a_reconnect_rereads_each_authority_scope() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepare(&release(), &request()).unwrap();
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    assert!(client.connect(&order, &key(ACCESS)).await.is_ok());
    let k3 = k3();
    let afters: Vec<Option<String>> = chain
        .state
        .lock()
        .unwrap()
        .proved_after
        .iter()
        .filter(|(account, _)| *account == k3)
        .map(|(_, after)| after.clone())
        .collect();
    assert_eq!(afters, [None, None, None]);
}

/// §2 and AVM SDK `statuses-and-errors.md`: only `consumed` is accepted; a message the node
/// refused or did not consume is a proven refusal; `not_final` or no answer stays unresolved.
#[tokio::test]
async fn sdk_outcomes_other_than_consumed_are_refused_or_unresolved() {
    use crate::sandbox::outcome;
    assert_eq!(outcome(Ok(())), Submission::Accepted);
    assert_eq!(
        outcome(Err(tee_seller::SendError::Refused("NonceReplay".into()))),
        Submission::Refused
    );
    assert_eq!(
        outcome(Err(tee_seller::SendError::unknown())),
        Submission::Unknown
    );
    let (client, chain, _, opens) = client(Submission::Refused, envd_answers());
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Refused)
    );
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 0));
    assert!(opens.origins.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_invalid_request_never_funds() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let mut r = request();
    r.features.covered_referral = true;
    assert_eq!(
        client.create(&r, &key(ACCESS)).await.err(),
        Some(Error::Invalid)
    );
    assert!(chain.state.lock().unwrap().funds.is_empty());
}

/// GOSH Sandbox §2, "the complete native deploy-body/event size bounds": the network takes at most
/// 65,536 bytes of a deploy of committed code. An order with a longer one is refused before its
/// address is funded, since nothing could ever run there.
#[tokio::test]
async fn an_order_that_the_network_cannot_take_funds_nothing() {
    // An `AvmDeployBody` of committed code: its header, the salt and the Init.
    let deploy_body = |order: &Prepared| 288 + order.salt.len() + order.init_bytes.len();
    let least = deploy_body(&prepare(&release(), &inference_request()).unwrap());
    for (body, sent) in [(65_536, 1), (65_537, 0), (200_000, 0)] {
        // A model name adds its bytes, its quotes and its comma.
        let more = body - least;
        let mut request = inference_request();
        let models = &mut request.inference.as_mut().unwrap().inference_policy.models;
        models.extend((1..more / 100).map(|n| format!("m{n:0>96}")));
        models.extend(["y".repeat(80), "z".repeat(more % 100 + 14)]);
        if let Ok(order) = prepare(&release(), &request) {
            assert_eq!(deploy_body(&order), body);
        }
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        let created = client.create(&request, &key(ACCESS)).await;
        let state = chain.state.lock().unwrap();
        assert_eq!((state.funds.len(), state.deploys), (sent, sent), "{body}");
        assert_eq!(created.err() == Some(Error::Invalid), sent == 0, "{body}");
    }
}

/// GOSH Sandbox §2 "checked rent/fees": native fees below what the order's Init and delivery take
/// are refused before the address is funded.
#[tokio::test]
async fn an_order_whose_fees_do_not_cover_it_funds_nothing() {
    let fees = tee_seller::sandbox::order_fees();
    for (native_fees, sent) in [(0, 0), (fees - 1, 0), (fees, 1)] {
        let request = Request {
            native_fees,
            ..request()
        };
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        let created = client.create(&request, &key(ACCESS)).await;
        assert_eq!(created.is_ok(), sent == 1, "{native_fees}");
        let state = chain.state.lock().unwrap();
        assert_eq!(
            (state.funds.len(), state.deploys),
            (sent, sent),
            "{native_fees}"
        );
    }
}

/// §2, Interfaces §3 "Unknown approval or mismatched bytes withhold spending": nothing is paid
/// unless the release is of the network and the packages of the client's link, the files of the
/// order's code are those of the release, the ids of that code follow from its hashes, and K3
/// admits a current daughter release that opens the release.
#[tokio::test]
async fn an_order_under_an_unapproved_release_funds_nothing() {
    type Change = fn(&mut Client<Arc<FakeChain>>, &mut ChainState);
    let release = Error::Unverified("daughter release");
    let market = Error::Unverified("network release");
    let cases: [(Change, Option<Error>); 10] = [
        (|_, _| {}, None),
        // The link, whose wallet pays, or the release is of another network or package vector.
        (
            |_, s| {
                let mut old = self::release();
                old.market_package_vector = changed_package(&old, 0);
                s.code_store = tee_seller::daughter_chain::code_store(&old);
            },
            Some(market.clone()),
        ),
        (|c, _| c.release.network[0] ^= 1, Some(market.clone())),
        (
            |c, _| c.release.market_package_vector = changed_package(&c.release, 0),
            Some(market),
        ),
        // K3 admits another manifest, no manifest is known, or its release is retired.
        (
            |c, _| c.manifests = vec![manifest_with(None)],
            Some(release.clone()),
        ),
        (|c, _| c.manifests.clear(), Some(release.clone())),
        (
            |_, s| {
                s.block_time = Some(LATE);
                s.k3_more = vec![fx::daughter_retiring(&k3(), &RELEASE_ID, LATE_CUTOFF)];
            },
            Some(release),
        ),
        (
            |c, _| c.release.order_selected_code_id = [5; 32],
            Some(Error::Unverified("order code")),
        ),
        // The code or the descriptor of another build.
        (
            |_, s| s.order_code = Some(([0x16; 32], [7; 32])),
            Some(Error::Unverified("order code")),
        ),
        (
            |_, s| s.order_code = Some(([6; 32], [0x17; 32])),
            Some(Error::Unverified("order code")),
        ),
    ];
    for (n, (change, refusal)) in cases.into_iter().enumerate() {
        let (mut client, chain, _, _) = client(Submission::Accepted, envd_answers());
        change(&mut client, &mut chain.state.lock().unwrap());
        let paid = usize::from(refusal.is_none());
        let created = client.create(&request(), &key(ACCESS)).await;
        assert_eq!(created.err(), refusal, "{n}");
        assert_eq!(chain.state.lock().unwrap().funds.len(), paid, "{n}");
    }
}

/// §2: the code hashes that `Network` compares are those of its two files.
#[test]
fn the_order_code_is_read_from_its_files() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = crate::sandbox::OrderArtifacts {
        wasm: dir.join("Cargo.toml"),
        acab: dir.join("absent"),
        descriptor: dir.join("src/lib.rs"),
    };
    let hash = sandbox_records::crypto::blake3;
    let expected = (
        hash(include_bytes!("../Cargo.toml")),
        hash(include_bytes!("lib.rs")),
    );
    assert_eq!(crate::sandbox::order_code(&files), Ok(expected));
    files.descriptor = files.acab.clone();
    assert_eq!(crate::sandbox::order_code(&files), Err(Error::Invalid));
}

#[tokio::test]
async fn a_cut_command_stream_is_unknown_and_not_redispatched() {
    let mut envd = envd_answers();
    envd.insert(
        "/process.Process/Start".into(),
        Some((
            200,
            process_stream(&[serde_json::json!({ "start": { "pid": 7 } })], false),
        )),
    );
    envd.insert("/files".into(), None);
    let (client, _, seen, _) = client(Submission::Accepted, envd);
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    let mut sink = |_: &[u8]| {};
    let mut sink2 = |_: &[u8]| {};
    let outcome = sandbox
        .run(
            None,
            "sleep 9",
            &BTreeMap::new(),
            None,
            &mut Output {
                stdout: &mut sink,
                stderr: &mut sink2,
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Unknown { pid: Some(7) });
    let error = sandbox
        .write(None, "a.txt", b"x".to_vec())
        .await
        .unwrap_err();
    assert_eq!(error, Error::Unresolved);
    assert_eq!(error.diagnostic_code(), "submission_unresolved");
    let requests = &seen.lock().unwrap().requests;
    let dispatched = |p: &str| requests.iter().filter(|r| r.1.starts_with(p)).count();
    assert_eq!(dispatched("/process.Process/Start"), 1);
    assert_eq!(dispatched("/files"), 1);
}

#[tokio::test]
async fn a_foreign_connection_key_gets_no_access() {
    let (client, _, seen, opens) = client(Submission::Accepted, envd_answers());
    *opens.spki.lock().unwrap() = [0x55; 32];
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Unverified("live attestation"))
    );
    // The Access exchange was never signed or submitted.
    let requests = &seen.lock().unwrap().requests;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.1 == "/v1/sandbox/session")
            .count(),
        2,
        "the session response and the evidence read, no Access"
    );
}

/// Extensions X12.1, Security Protocol S4: the answer itself says how many replacements there are,
/// so the reads end at one that the delivered daughter did not sign for the asked generation.
#[tokio::test]
async fn the_reads_end_at_a_replacement_that_the_daughter_did_not_sign() {
    struct Daughter {
        evidence: Vec<u8>,
        rekey: Vec<u8>,
        reads: usize,
    }
    #[async_trait]
    impl Exchange for Daughter {
        fn spki_sha256(&self) -> [u8; 32] {
            SPKI
        }
        async fn request(
            &mut self,
            _: http::Method,
            _: &str,
            _: &[(&'static str, String)],
            body: Vec<u8>,
            sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
        ) -> crate::Result<u16> {
            let rekey = String::from_utf8(body).unwrap().contains("rekey");
            self.reads += usize::from(rekey);
            sink(if rekey { &self.rekey } else { &self.evidence });
            Ok(200)
        }
    }
    let w = world();
    let live = opening(&w.delivery.manifest, sbc3::STAGE_SESSION, [0x44; 32]);
    let scope = Scope {
        lease: w.order.address,
        delivery_sha256: w.delivery.sha256(),
    };
    let offer = session::Offer {
        delivery: w.opening(),
        certificate: w.carrier(),
        evidence_sha256: w.evidence.sha256(),
        live_sha256: live.sha256(),
        current_generation: 5,
        current_binding_sha256: w.delivery.sha256(),
        access: Access {
            network: release().network,
            lease: scope.lease,
            request_sha256: scope.sha256(),
            tls_spki_sha256: SPKI,
            challenge: [0x99; 32],
        },
    };
    let signed = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
    let mut foreign = signed.clone();
    foreign.signature = key(DIRECT).sign(&foreign.record.sha256()).to_bytes();
    for (rekey, reads) in [(signed, 2), (foreign, 1)] {
        let mut daughter = Daughter {
            evidence: w.evidence.to_canonical(),
            rekey: rekey.to_canonical(),
            reads: 0,
        };
        let read =
            session::read_openings(&mut daughter, &w.selected(), &scope, &offer, &live).await;
        assert_eq!((read.is_err(), daughter.reads), (true, reads));
    }
}

/// Interfaces §4.3: another key opens no address, and a box that opens to another address than the
/// binding's Boot gives no session.
#[tokio::test]
async fn an_address_box_of_another_key_or_address_gives_no_session() {
    let mut w = world();
    let spki = [0x71; 32];
    let boot = Boot {
        endpoint: Origin::parse("https://203.0.113.9:1024").unwrap(),
        ..boot(spki)
    };
    let session = Session {
        boot_sha256: boot.sha256(),
        tls_spki_sha256: spki,
        ..w.delivery.manifest.clone()
    };
    let moved = rekey_of(
        &w,
        1,
        w.delivery.sha256(),
        opening(&boot, sbc3::STAGE_BOOT, [0x61; 32]),
        opening(&session, sbc3::STAGE_SESSION, [0x62; 32]),
        None,
    );
    w.rekeys = vec![moved];
    let order = w.order.clone();
    let (client, chain, seen, opens) = client_of(w.clone(), Submission::Accepted, envd_answers());
    *opens.spki.lock().unwrap() = w.session().tls_spki_sha256;
    chain.state.lock().unwrap().visible = [
        created(&order),
        vec![w.delivered(), w.rekeyed(&w.rekeys[0])],
    ]
    .concat();
    let refused = Some(Error::Unverified("sandbox address"));
    assert_eq!(client.connect(&order, &key(0x7e)).await.err(), refused);
    assert!(opens.origins.lock().unwrap().is_empty());
    assert_eq!(client.connect(&order, &key(ACCESS)).await.err(), refused);
    assert_eq!(*opens.origins.lock().unwrap(), [origin()]);
    let signed = seen.lock().unwrap().requests.iter().any(|r| {
        r.1 == "/v1/sandbox/session" && String::from_utf8_lossy(&r.3).contains("\"signature\"")
    });
    assert!(!signed);
}

/// Extensions X12, Interfaces §4.3: the order's own events name every replacement and the current
/// address. The client opens that address and signs Access only when the daughter presents
/// exactly the bindings that the order accepted, not an earlier, a later or another one.
#[tokio::test]
async fn the_order_names_the_current_binding_and_its_address() {
    let mut w = world();
    let moved = Origin::parse("https://203.0.113.9:1024").unwrap();
    let first = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
    let second = rekey_at(&w, 2, first.record.sha256(), [0x72; 32], moved);
    let other = rekey(&w, 1, w.delivery.sha256(), [0x73; 32]);
    let order = w.order.clone();
    // The replacements that the order accepted, those that the daughter presents, its address.
    let cases = [
        (vec![&first, &second], vec![&first, &second], moved),
        (vec![&first, &second], vec![&first], moved),
        (vec![&first, &second], vec![], moved),
        (vec![&first], vec![], origin()),
        (vec![&first], vec![&other], origin()),
        (vec![&first], vec![&first, &second], origin()),
        (vec![], vec![&first], origin()),
    ];
    for (i, (accepted, presented, address)) in cases.into_iter().enumerate() {
        w.rekeys = presented.into_iter().cloned().collect();
        let (client, chain, seen, opens) =
            client_of(w.clone(), Submission::Accepted, envd_answers());
        *opens.spki.lock().unwrap() = w.session().tls_spki_sha256;
        let mut events = [created(&order), vec![w.delivered()]].concat();
        events.extend(accepted.into_iter().map(|r| w.rekeyed(r)));
        chain.state.lock().unwrap().visible = events;
        let info = client.get_info(&order).await.unwrap();
        assert_eq!(info.endpoint, Some(sealed(&order.address, address)), "{i}");
        let sandbox = client.connect(&order, &key(ACCESS)).await;
        assert_eq!(*opens.origins.lock().unwrap(), [address], "{i}");
        let refused = (i > 0).then_some(Error::Unverified("current binding"));
        assert_eq!(sandbox.err(), refused, "{i}");
        let signed = seen.lock().unwrap().requests.iter().any(|r| {
            r.1 == "/v1/sandbox/session" && String::from_utf8_lossy(&r.3).contains("\"signature\"")
        });
        assert_eq!(signed, i == 0, "{i}");
    }
}

/// Extensions X12: the address of a replacement is taken only from the Session that its event
/// commits, in the parts of that event; nothing is opened else.
#[tokio::test]
async fn a_replacement_whose_event_does_not_hold_its_session_is_refused() {
    let w = world();
    let first = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
    let moved = Origin::parse("https://203.0.113.9:8700").unwrap();
    let another = rekey_at(&w, 1, w.delivery.sha256(), [0x71; 32], moved);
    let mut foreign = w.rekeyed(&first);
    foreign.parts = w.rekeyed(&another).parts;
    let mut absent = w.rekeyed(&first);
    absent.parts.clear();
    let mut cut = w.rekeyed(&first);
    cut.parts.pop();
    for replaced in [foreign, absent, cut] {
        let (client, chain, _, opens) = client_of(w.clone(), Submission::Accepted, envd_answers());
        chain.state.lock().unwrap().visible =
            [created(&w.order), vec![w.delivered(), replaced]].concat();
        let refused = Some(Error::Unverified("rekey event"));
        assert_eq!(client.get_info(&w.order).await.err(), refused);
        assert_eq!(client.connect(&w.order, &key(ACCESS)).await.err(), refused);
        assert!(opens.origins.lock().unwrap().is_empty());
    }
}

#[test]
fn the_live_session_must_be_the_attested_key_of_this_connection() {
    let w = world();
    let live = opening(&w.delivery.manifest, sbc3::STAGE_SESSION, [0x44; 32]);
    let placement = &w.evidence.boot.record.placement;
    let check = |live, placement, spki| {
        session::check_live(
            live,
            &w.delivery.manifest,
            placement,
            spki,
            &platform(),
            None,
        )
    };
    check(&live, placement, &SPKI).unwrap();
    assert!(check(&live, placement, &[0x55; 32]).is_err());
    let mut stale = live.clone();
    stale.challenge = [0x45; 32];
    assert!(check(&stale, placement, &SPKI).is_err());
    // GOSH Sandbox §4: no miner REPORT_DATA substitution; the report binds the daughter value.
    let mut miner = live.clone();
    miner.evidence = synthetic::attestation(&[0x11; 64]);
    assert!(check(&miner, placement, &SPKI).is_err());
    // Interfaces §2 Placement: the direct placement's CSP is the authenticated VLEK's.
    let other = Placement::Vlek {
        hosting_profile_sha256: [0x9d; 32],
        csp_id: b"other-csp".to_vec(),
        allocation_id: b"vm-1".to_vec(),
    };
    assert!(check(&live, &other, &SPKI).is_err());
}

#[tokio::test]
async fn kill_closes_once_and_reports_the_proven_outcome() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    let info = client.get_info(&order).await.unwrap();
    assert_eq!(info.state, "active");
    assert_eq!(info.seller_wallet, Some(seller_wallet()));
    assert_eq!(info.endpoint, Some(sealed(&order.address, origin())));
    let closed = client.kill(&order).await.unwrap();
    // The bill of an early close is that of the close event alone.
    assert_eq!(
        closed,
        Closed {
            delivered: true,
            closed_at: synthetic::NOW + 10,
            starts_at: synthetic::NOW,
            ends_at: ENDS_AT,
            paid: 50,
            rent_refund: 250,
            refund: 257,
        }
    );
    assert_eq!(client.kill(&order).await.unwrap(), closed);
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    assert_eq!(client.get_info(&order).await.unwrap().state, "closed");
    assert!(matches!(
        client.connect(&order, &key(ACCESS)).await,
        Err(Error::State(_))
    ));
}

/// The buyer waits for the seller's module: its answers are failures.
fn undelivered(answers: std::ops::RangeInclusive<u64>, reason: &str) -> Vec<(A64, Vec<Event>)> {
    let d = module_delivery();
    let order = prepared();
    // The seller program's own order for the customer's lease.
    let purchase = tee_seller::sandbox::Purchase {
        operator: d.operator,
        order: d.order,
        provider: d.provider,
        provider_name: "vpsbg".into(),
        hosting_profile_sha256: [0x9d; 32],
        tenant_sha256: [0x9e; 32],
        release_id: d.release_id,
        module_release_id: d.module_release_id,
        module_generation: d.generation,
        price: 10,
    };
    let ordering = SELLER_ID;
    let (_, call) = tee_seller::sandbox::daughter_order(
        &release(),
        &order.verified(),
        &purchase,
        &key(SELLER),
        &SELLER_ID,
        1,
        &ordering,
    )
    .unwrap();
    let oc = d.order_contract;
    let daughter = fx::daughter_ordered(
        &public(SELLER),
        &oc,
        &d.ordering_wallet,
        d.order,
        &call.body,
        10,
    );
    let mut paid = fx::event(
        &oc,
        "deploy.order",
        &[
            fx::data("name", b"vpsbg"),
            fx::num("order", d.order),
            ("price".to_owned(), "u128", "10".to_owned()),
            fx::num("provider", d.provider.into()),
            fx::data("release_id", &d.release_id),
            fx::data("wallet", &d.ordering_wallet),
        ],
        10,
    );
    (paid.block_id, paid.tx_hash) = (daughter.block_id.clone(), daughter.tx_hash.clone());
    let failed = answers.map(|attempt| {
        let mut code = if attempt == 5 {
            reason.as_bytes().to_vec()
        } else {
            b"bad_secret".to_vec()
        };
        code.resize(32, 0);
        let fields = [
            fx::data("answer_sha256", &[attempt as u8; 32]),
            fx::num("attempt", attempt),
            fx::data("code", &code),
            fx::data("failed_ids", &[0; 4]),
            fx::data("image_id_sha256", &[0; 32]),
            fx::num("kind", 1),
            fx::data("machine_id_sha256", &[0; 32]),
            fx::data("operator", &d.operator),
            fx::num("order", d.order),
            fx::num("step", 4),
            fx::data("wallet", &d.ordering_wallet),
        ];
        let mut event = fx::event(&d.nitro, "deploy.result", &fields, 20 + attempt as u8);
        event.time = synthetic::NOW + attempt;
        event
    });
    let failed = failed.collect();
    vec![(oc, vec![paid, daughter]), (d.nitro, failed)]
}

/// M D4: once the module's attempt fails permanently, `create` closes the order from the customer's
/// wallet and returns the reason and the refund; four curable failures, or those of another order, end
/// nothing.
#[tokio::test(start_paused = true)]
async fn an_order_that_is_not_delivered_is_closed_with_its_reason_and_refund() {
    for reason in [
        "provider_rejected_402",
        "repeat_provider_refused_409",
        "repeat_policy_rejected",
        "order_time_exceeded",
    ] {
        check_refund(reason).await;
    }
}

async fn check_refund(expected: &'static str) {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    {
        let mut s = chain.state.lock().unwrap();
        s.period = std::time::Duration::from_secs(2);
        s.delivery_at_read = Some(usize::MAX);
        s.module_more = undelivered(1..=4, expected);
    }
    let later = chain.clone();
    let fifth = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(4_000)).await;
        assert_eq!(
            later.state.lock().unwrap().closes,
            0,
            "closed after four curable failures"
        );
        later.state.lock().unwrap().module_more = undelivered(1..=5, expected);
    });
    let created = client.create(&request(), &key(ACCESS)).await;
    fifth.await.unwrap();
    let Err(Error::Undelivered { reason, refund }) = created else {
        panic!("the order is still waited for");
    };
    assert_eq!((reason.as_str(), refund), (expected, prepared().rent));
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    // A closed order waits for nothing.
    assert_eq!(client.undelivered(&prepared()).await, Ok(None));
}

/// M D4: a program that restarted reads the reason of the waiting order again.
#[tokio::test]
async fn an_undelivered_order_names_its_reason_after_a_restart() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepared();
    {
        let mut s = chain.state.lock().unwrap();
        s.visible = created(&order);
        s.module_more = undelivered(1..=5, "provider_rejected_402");
    }
    let reason = client.undelivered(&order).await;
    assert_eq!(reason, Ok(Some("provider_rejected_402".into())));
    // A failure of a later delivered order is none.
    let delivered = chain.world.delivered();
    chain.state.lock().unwrap().visible.push(delivered);
    assert_eq!(client.undelivered(&order).await, Ok(None));
}

/// `rent_on_network::open`; a wait without an end fails the test.
async fn opened(client: &Client<Arc<FakeChain>>) -> crate::Result<crate::sandbox::Sandbox> {
    let (request, access) = (request(), key(ACCESS));
    let open = rent_on_network::open(client, &request, &access);
    let day = std::time::Duration::from_secs(86_400);
    let opened = tokio::time::timeout(day, open).await;
    opened.expect("the order is still waited for")
}

/// M D4: no miner and no module ever answers the paid order. Its client closes it itself once the
/// chain time since the payment exceeds the ordered time, not at the ordered time and not by the
/// local clock, for a new order and for one that an earlier run left.
#[tokio::test(start_paused = true)]
async fn an_order_that_nobody_answers_is_closed_after_its_ordered_time() {
    let end = synthetic::NOW + request().seconds;
    for left in [false, true] {
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        {
            let mut s = chain.state.lock().unwrap();
            s.period = std::time::Duration::from_secs(2);
            s.delivery_at_read = Some(usize::MAX);
            s.block_time = Some(end);
            if left {
                s.visible = created(&prepared());
                s.initialized = true;
            }
        }
        let later = chain.clone();
        let passed = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(4_000)).await;
            let mut s = later.state.lock().unwrap();
            assert_eq!(s.closes, 0, "closed at the ordered time");
            s.block_time = Some(end + 1);
        });
        let Err(error) = opened(&client).await else {
            panic!("no sandbox was delivered");
        };
        passed.await.unwrap();
        let refund = prepared().rent;
        let reason = "order_time_exceeded".into();
        assert_eq!(error, Error::Undelivered { reason, refund }, "{left}");
        assert_eq!(chain.state.lock().unwrap().closes, 1, "{left}");
        // The next start finds the closed order and closes nothing.
        assert!(matches!(opened(&client).await, Err(Error::State(_))));
        assert_eq!(chain.state.lock().unwrap().closes, 1, "{left}");
    }
}

/// M D4: with each single request of the wait and of its close unanswered, and with a long outage,
/// the order of an earlier run is closed once and refunded.
#[tokio::test(start_paused = true)]
async fn the_close_after_the_ordered_time_survives_each_unanswered_request() {
    let mut k = 0;
    loop {
        let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
        {
            let mut s = chain.state.lock().unwrap();
            s.visible = created(&prepared());
            s.period = std::time::Duration::from_secs(2);
            s.block_time = Some(synthetic::NOW + request().seconds + 1);
            s.lost = if k == 0 { 1..200 } else { k..k + 1 };
        }
        let error = opened(&client).await.err();
        let refund = prepared().rent;
        let reason = "order_time_exceeded".into();
        assert_eq!(error, Some(Error::Undelivered { reason, refund }), "{k}");
        let s = chain.state.lock().unwrap();
        assert_eq!(s.closes, 1, "{k}");
        if k > s.asked {
            break;
        }
        k += 1;
    }
    assert!(k > 5);
}

/// GOSH Sandbox §5: the first of the delivery and the close wins at the order. A delivery that the
/// client sees before its close goes out keeps the order open, whatever the reason to close was.
#[tokio::test(start_paused = true)]
async fn a_delivery_before_the_close_of_a_waiting_order_is_used() {
    let end = synthetic::NOW + request().seconds;
    for reason in ["order_time_exceeded", "provider_rejected_402"] {
        // The read of the close is the third one of a kept order and the fourth one of a new one.
        for (left, read) in [(true, 3), (false, 4)] {
            let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
            {
                let mut s = chain.state.lock().unwrap();
                s.period = std::time::Duration::from_secs(2);
                s.delivery_at_read = Some(read);
                if reason == "order_time_exceeded" {
                    s.block_time = Some(end + 1);
                } else {
                    s.module_more = undelivered(1..=5, reason);
                }
                if left {
                    s.visible = created(&prepared());
                    s.initialized = true;
                }
            }
            let sandbox = opened(&client).await;
            assert!(sandbox.is_ok(), "{reason} {left}: {:?}", sandbox.err());
            assert_eq!(chain.state.lock().unwrap().closes, 0, "{reason} {left}");
        }
    }
}

#[allow(dead_code)]
#[path = "../examples/rent_on_network.rs"]
mod rent_on_network;
mod results;

/// §2: the customer example orders once, whatever step of the order an earlier run reached, runs
/// its command on the verified connection and closes the lease with its proved refund.
#[tokio::test(start_paused = true)]
async fn the_customer_example_continues_one_order_and_closes_it() {
    let (client, chain, seen, _) = client(Submission::Accepted, envd_answers());
    let access = key(ACCESS);
    // The delivery comes some reads after the deploy, and a read fails meanwhile.
    chain.state.lock().unwrap().delivery_at_read = Some(4);
    chain.state.lock().unwrap().failing_reads = 1;
    let mut sandbox = rent_on_network::open(&client, &request(), &access)
        .await
        .unwrap();
    let mut stdout = Vec::new();
    let outcome = sandbox
        .run(
            None,
            "echo hello",
            &BTreeMap::new(),
            None,
            &mut Output {
                stdout: &mut |bytes| stdout.extend_from_slice(bytes),
                stderr: &mut |_| {},
            },
        )
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Finished { exited: true, .. }));
    assert_eq!(stdout, b"hello\n");
    let sessions = || {
        let seen = seen.lock().unwrap();
        let attested = |r: &&Sent| r.1 == "/v1/sandbox/attest";
        seen.requests.iter().filter(attested).count()
    };
    assert_eq!(sessions(), 1);
    // A second run of the program attests a new connection to the same order.
    rent_on_network::open(&client, &request(), &access)
        .await
        .unwrap();
    assert_eq!(sessions(), 2);
    let closed = rent_on_network::close(&client, &prepared()).await.unwrap();
    assert!(closed.delivered);
    assert_eq!(
        rent_on_network::close(&client, &prepared()).await,
        Ok(closed)
    );
    let state = chain.state.lock().unwrap();
    assert_eq!((state.funds.len(), state.deploys, state.closes), (1, 1, 1));
}

/// §2: the nonce and the access key of an order are on disk before its funding, and a run with
/// other terms never makes a second order beside the saved one.
#[test]
fn the_customer_example_keeps_its_order_before_funding() {
    let name = format!("rent-on-network-{}.json", std::process::id());
    let file = std::env::temp_dir().join(name);
    let prepare_with = |seconds: u64| {
        move |saved: &rent_on_network::Saved| {
            let access_key = SigningKey::from_bytes(&saved.access_key);
            let request = Request {
                nonce: saved.nonce,
                access_key: access_key.verifying_key().to_bytes(),
                seconds,
                ..request()
            };
            prepare(&release(), &request).map_err(|error| error.to_string())
        }
    };
    let first = rent_on_network::saved(&file, prepare_with(60)).unwrap();
    let again = rent_on_network::saved(&file, prepare_with(60)).unwrap();
    let other = rent_on_network::saved(&file, prepare_with(61));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    std::fs::remove_file(&file).unwrap();
    assert_eq!((again.order, again.nonce), (first.order, first.nonce));
    assert_eq!(*again.access_key, *first.access_key);
    assert!(other.err().unwrap().contains("other terms"));
    assert_eq!(mode & 0o777, 0o600);
}

/// §2: the principal goes only to the address of the key that signs the deploy: a request whose
/// customer key is not the wallet key's is refused before anything is funded or deployed.
#[tokio::test]
async fn a_customer_key_other_than_the_deploy_key_funds_nothing() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().wallet = Some(public(7));
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Invalid)
    );
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys, s.reads), (0, 0, 0));
}

/// Interfaces §5 kill, M G11: a close the order refuses ends `kill` with the refusal status the
/// customer wallet's proven `tee.call.failed` carries; it is not resent.
#[tokio::test]
async fn kill_reports_the_orders_refusal_of_the_close() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    chain.state.lock().unwrap().close_refusal = Some(12);
    assert_eq!(client.kill(&order).await, Err(Error::Failed(12)));
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    // An earlier refusal is not taken for the outcome of a later close.
    chain.state.lock().unwrap().close_refusal = None;
    assert!(client.kill(&order).await.is_ok());
    assert_eq!(chain.state.lock().unwrap().closes, 2);
}

/// M G11: a refusal that names the close's W1 ingress nonce ends `kill` with its status; the
/// refusal of another nonce is not this close's outcome.
#[tokio::test]
async fn kill_matches_the_refusal_by_the_closes_nonce() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    {
        let mut s = chain.state.lock().unwrap();
        s.close_refusal = Some(12);
        s.refusal_nonce = true;
    }
    assert_eq!(client.kill(&order).await, Err(Error::Failed(12)));
}

/// X2: an unknown close is never repeated and never fails `kill` by itself: the client reads the
/// order once per block production time and returns once its native outcome, the order's
/// CLOSED, shows; while it does not show, nothing else is sent.
#[tokio::test(start_paused = true)]
async fn an_unknown_close_waits_for_the_closed_order_without_repetition() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    let period = std::time::Duration::from_secs(2);
    {
        let mut s = chain.state.lock().unwrap();
        s.period = period;
        s.close_unknown = true;
    }
    let landed = chain.clone();
    let waited = tokio::spawn(async move {
        // Ten block production times with no CLOSED: still only the one close.
        tokio::time::sleep(10 * period).await;
        let mut s = landed.state.lock().unwrap();
        s.visible.push(landed.world.closed(true));
        s.closes
    });
    let closed = client.kill(&order).await.unwrap();
    assert!(closed.delivered);
    assert_eq!(waited.await.unwrap(), 1);
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    assert_eq!(client.get_info(&order).await.unwrap().state, "closed");
}

/// X2, P19: the queuing node's answer that the unknown close left its queue without being
/// consumed ends `kill` as refused without a second close; a later `kill` is a new decision that
/// sends a new close.
#[tokio::test(start_paused = true)]
async fn an_unknown_close_that_was_not_consumed_is_refused() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    {
        let mut s = chain.state.lock().unwrap();
        s.period = std::time::Duration::from_secs(2);
        s.close_unknown = true;
        s.not_consumed = Some("expired".into());
    }
    assert_eq!(client.kill(&order).await, Err(Error::Refused));
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    {
        let mut s = chain.state.lock().unwrap();
        s.close_unknown = false;
        s.not_consumed = None;
    }
    assert!(client.kill(&order).await.is_ok());
    assert_eq!(chain.state.lock().unwrap().closes, 2);
}

/// §2, X2: an unknown deploy is never repeated and never fails the creation by itself: the client
/// reads the order once per block production time and goes on once its native lifecycle shows.
#[tokio::test(start_paused = true)]
async fn an_unknown_deploy_waits_for_the_orders_native_lifecycle_without_repetition() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let period = std::time::Duration::from_secs(2);
    {
        let mut s = chain.state.lock().unwrap();
        s.period = period;
        s.deploy_unknown = true;
    }
    let landed = chain.clone();
    let order = prepared();
    let waited = tokio::spawn(async move {
        // Ten block production times with nothing at the order: still only the one deploy.
        tokio::time::sleep(10 * period).await;
        let mut s = landed.state.lock().unwrap();
        s.initialized = true;
        s.visible.extend(created(&order).into_iter().take(2));
        (s.funds.len(), s.deploys)
    });
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    assert_eq!(waited.await.unwrap(), (1, 1));
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 1));
}

/// P19: the queuing node's answer that the unknown deploy left its queue without being consumed
/// ends the creation as refused, with nothing deployed or funded again.
#[tokio::test(start_paused = true)]
async fn an_unknown_deploy_that_was_not_consumed_is_refused() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    {
        let mut s = chain.state.lock().unwrap();
        s.period = std::time::Duration::from_secs(2);
        s.deploy_unknown = true;
        s.not_consumed = Some("expired".into());
    }
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Refused)
    );
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 1));
}

/// X2: a failed read while the native outcome of a funding or a deploy is awaited decides
/// nothing: the creation goes on reading and never funds or deploys twice.
#[tokio::test(start_paused = true)]
async fn failed_reads_after_a_funding_or_a_deploy_decide_nothing() {
    let (client, chain, _, _) = client(Submission::Unknown, envd_answers());
    let period = std::time::Duration::from_secs(2);
    {
        let mut s = chain.state.lock().unwrap();
        s.period = period;
        s.fail_after_send = 3;
    }
    let principal = prepared().principal;
    let landed = chain.clone();
    let funded = tokio::spawn(async move {
        tokio::time::sleep(10 * period).await;
        let mut s = landed.state.lock().unwrap();
        let to = s.funds[0].0;
        s.balance.insert(to, principal);
    });
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    funded.await.unwrap();
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys), (1, 1));
}

/// X2: a failed read while the native outcome of a close is awaited decides nothing: `kill`
/// goes on reading until the order's CLOSED and never closes twice.
#[tokio::test(start_paused = true)]
async fn failed_reads_after_a_close_decide_nothing() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    client.create(&request(), &key(ACCESS)).await.unwrap();
    let order = prepared();
    {
        let mut s = chain.state.lock().unwrap();
        s.period = std::time::Duration::from_secs(2);
        s.fail_after_send = 3;
    }
    assert!(client.kill(&order).await.is_ok());
    assert_eq!(chain.state.lock().unwrap().closes, 1);
}

/// M C17.1: concurrent reads of one fact account through one client hold each row once.
#[tokio::test]
async fn concurrent_fact_reads_hold_each_row_once() {
    let (client, _, _, _) = client(Submission::Accepted, envd_answers());
    let k3 = k3();
    let (a, b) = tokio::join!(
        client.account_events(&k3, None),
        client.account_events(&k3, None)
    );
    let n = k3_facts().len();
    assert_eq!((a.unwrap().len(), b.unwrap().len()), (n, n));
    assert_eq!(client.account_events(&k3, None).await.unwrap().len(), n);
}

/// M 3.1: while a part of a history is missing, each read brings the rows after it again; they
/// count once, and the missing one comes later in its place.
#[tokio::test]
async fn a_missing_fact_comes_later_once_and_in_its_place() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let k3 = k3();
    let mut more = k3_facts();
    for (at, event) in more.iter_mut().enumerate() {
        event.lt = (1_000 + at).to_string();
    }
    let whole = [k3_facts(), more.clone()].concat();
    let mut there = whole.clone();
    there.remove(1);
    {
        let mut s = chain.state.lock().unwrap();
        s.k3_more = more;
        s.k3_lacks = Some(1);
    }
    for _ in 0..3 {
        assert_eq!(client.account_events(&k3, None).await.unwrap(), there);
    }
    chain.state.lock().unwrap().k3_lacks = None;
    for _ in 0..2 {
        assert_eq!(client.account_events(&k3, None).await.unwrap(), whole);
    }
}

/// GOSH Sandbox §2, §5: a native inference order carries the customer's recovery key and policy in
/// its committed Terms, so terms_sha256 and the order address bind them.
#[test]
fn an_inference_request_commits_its_recovery_key_and_policy() {
    let r = inference_request();
    let p = prepare(&release(), &r).unwrap();
    assert_eq!(p.init.order.terms.inference, r.inference);
    assert!(!p.init.order.terms.referral_policy.covered);
    assert_ne!(p.address, prepared().address);
    assert_eq!(p.rent, prepared().rent);
}

fn inference_session(seed: &[u8; 32], capsule: &[u8; sbc3::CAPSULE_LEN]) -> Session {
    let mut m = prepared_session();
    m.inference = Some(SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
            wallet_id: [0x74; 32],
            operational_key: SigningKey::from_bytes(seed).verifying_key().to_bytes(),
            generation: 1,
        },
        recovery_capsule_sha256: sha256(capsule),
        inference_policy_sha256: [8; 32],
    });
    m
}

fn prepared_session() -> Session {
    let p = prepared();
    Session {
        network: release().network,
        lease: p.address,
        terms_sha256: p.terms_sha256,
        seller_wallet: [7; 64],
        parent_identity_sha256: [1; 32],
        daughter_release: RELEASE_ID,
        boot_sha256: [2; 32],
        assignment_sha256: [3; 32],
        profile: profile(),
        observed_resources: profile(),
        artifacts: Artifacts {
            rootfs_sha256: [4; 32],
            runsc_sha256: [5; 32],
            enforcement_sha256: [6; 32],
        },
        accounting_pubkey: public(ACCOUNTING),
        tls_spki_sha256: SPKI,
        endpoint: [8; address::LEN],
        inference: None,
    }
}

/// GOSH Sandbox §5 (T §10.11 suite): the capsule opens only with the customer's recovery secret
/// under exactly its network and order, and recovery checks the committed digest, the Session
/// buyer key and derives the canonical K1 wallet.
#[test]
fn the_recovery_capsule_opens_only_for_its_order_and_session() {
    use crate::capsule;
    let seed = [0x33; 32];
    let m = prepared_session();
    let capsule = capsule::seal(&recovery_key(), &m.network, &m.lease, &seed).unwrap();
    assert_eq!(capsule.len(), 80);
    // Fresh encapsulation: a second seal of the same seed differs.
    assert_ne!(
        capsule,
        capsule::seal(&recovery_key(), &m.network, &m.lease, &seed).unwrap()
    );
    let session = inference_session(&seed, &capsule);
    let recovered = capsule::recover(&release(), &session, &RECOVERY_SECRET, &capsule).unwrap();
    assert_eq!(*recovered.seed, seed);
    let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    assert_eq!(recovered.buyer_wallet_pubkey, pubkey);
    let r = release();
    assert_eq!(
        recovered.wallet,
        sbc3::wallet(&r.network, &r.market_package_vector, &[0x74; 32]).unwrap()
    );
    let refused = |s: &Session, secret: &[u8; 32], c: &[u8; 80]| {
        capsule::recover(&release(), s, secret, c).err()
    };
    let unverified = Some(Error::Unverified("recovery capsule"));
    // Another secret, a tampered capsule, another order or network in the AAD.
    assert_eq!(refused(&session, &[0x5b; 32], &capsule), unverified);
    let mut tampered = capsule;
    tampered[40] ^= 1;
    assert_eq!(
        refused(
            &inference_session(&seed, &tampered),
            &RECOVERY_SECRET,
            &tampered
        ),
        unverified
    );
    assert!(capsule::open(&RECOVERY_SECRET, &m.network, &[0; 64], &capsule).is_none());
    assert!(capsule::open(&RECOVERY_SECRET, &[0; 32], &m.lease, &capsule).is_none());
    // A Session whose digest or buyer key is not the capsule's, or without inference.
    let other = capsule::seal(&recovery_key(), &m.network, &m.lease, &seed).unwrap();
    assert_eq!(refused(&session, &RECOVERY_SECRET, &other), unverified);
    let mut wrong_key = inference_session(&seed, &capsule);
    wrong_key.inference.as_mut().unwrap().buyer_wallet =
        sandbox_records::BuyerWalletIdentity::Stable {
            wallet_id: [4; 32],
            operational_key: public(9),
            generation: 1,
        };
    assert_eq!(refused(&wrong_key, &RECOVERY_SECRET, &capsule), unverified);
    assert_eq!(
        refused(&prepared_session(), &RECOVERY_SECRET, &capsule),
        unverified
    );
}

/// Interfaces §4.3: the Access success carries recovery_capsule exactly when the Session has
/// inference = true.
#[test]
fn the_token_response_carries_the_capsule_exactly_on_inference() {
    let token = format!(r#"{{"access_token":"{}"}}"#, "11".repeat(32));
    let both = format!(
        r#"{{"access_token":"{}","recovery_capsule":"{}"}}"#,
        "11".repeat(32),
        "22".repeat(80)
    );
    assert_eq!(
        session::token(token.as_bytes(), false),
        Ok(([0x11; 32], None))
    );
    assert_eq!(
        session::token(both.as_bytes(), true),
        Ok(([0x11; 32], Some([0x22; 80])))
    );
    assert!(session::token(token.as_bytes(), true).is_err());
    assert!(session::token(both.as_bytes(), false).is_err());
}

/// W1, S8.2. The historical Delivery stays readable across owner rotations.
/// Only the newest operational slot can authorize the next payment.
#[test]
fn a_rotation_and_clear_preserve_the_inference_address_and_committed_identity() {
    use sandbox_records::BuyerWalletIdentity;
    use tee_seller::daughter_chain::{prepared_buyer, session_wallet_id, wallet_authority};
    let order = prepared();
    let r = release();
    let id = session_wallet_id(&order.payer, &order.address);
    let account = r.seller_wallet(&id).unwrap();
    let key = public(0x71);
    let identity = BuyerWalletIdentity::Stable {
        wallet_id: id,
        operational_key: key,
        generation: 1,
    };
    let mut history = vec![
        wallet_init(&account, &id, 0xb1),
        install(&order, &account, &key),
    ];
    let checkpoint = prepared_buyer(&r, &order.payer, &order.address, identity, &history).unwrap();
    for (generation, current) in [(2, public(0x72)), (3, [0; 32]), (4, key)] {
        let row = fx::with_field(
            &install(&order, &account, &current),
            "generation",
            &generation.to_string(),
        );
        history.push(row);
        assert_eq!(
            wallet_authority(&r, &account, &history),
            Some((id, current, generation))
        );
        assert_eq!(
            prepared_buyer(&r, &order.payer, &order.address, identity, &history),
            Some(checkpoint)
        );
    }
    assert!(prepared_buyer(&r, &[9; 64], &order.address, identity, &history).is_none());
}

/// Interfaces §4.3 buyer_wallet_init: only the VM's account Init of the exact canonical K1 wallet
/// of the committed stable Session ID. The deploy signer can be any sender.
#[test]
fn the_buyer_wallet_init_pins_the_wallet_id_and_release() {
    use crate::lifecycle::buyer_wallet_init;
    let r = release();
    let buyer = [0x71; 32];
    let wallet = sbc3::wallet(&r.network, &r.market_package_vector, &buyer).unwrap();
    let init = wallet_init(&wallet, &buyer, 0xb1);
    let expected = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 4,
    });
    assert_eq!(
        buyer_wallet_init(&r, &buyer, std::slice::from_ref(&init)),
        expected
    );
    let named = Event {
        event_name: "tee.other".into(),
        ..init.clone()
    };
    let unsalted = Event {
        fields: vec![],
        ..init
    };
    let (salted, foreign) = (
        wallet_init(&wallet, &public(0x72), 0xb1),
        wallet_init(&[3; 64], &buyer, 0xb1),
    );
    for bad in [salted, unsalted, foreign, named] {
        assert_eq!(buyer_wallet_init(&r, &buyer, &[bad]), None);
    }
}

/// Security Protocol S3, M K4 (approved D2): the client opens the current selection of the
/// platform verifier with its pinned executable. A later selection that it cannot open refuses
/// the connection before any secret, fail-closed; the opened initial selection proceeds.
#[tokio::test]
async fn an_unopenable_current_selection_refuses_the_connection() {
    let (control, _, _, _) = client(Submission::Accepted, envd_answers());
    assert!(control.create(&request(), &key(ACCESS)).await.is_ok());
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    chain.state.lock().unwrap().verifier_more =
        vec![fx::code_selected(&snp_verifier(), &[0x6d; 32], &[0x6e; 32])];
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Unverified("daughter release"))
    );
}

/// Extensions X12: each historical appraisal view names the policy that the parent applied, one of
/// the selected code: another policy_sha256 refuses the connection.
#[tokio::test]
async fn an_appraisal_view_of_another_policy_is_refused() {
    let applied = view().policies[0].policy_sha256;
    for (boot, session) in [(applied, applied), ([9; 32], applied), (applied, [9; 32])] {
        let mut w = world();
        w.evidence.boot_view.policies[0].policy_sha256 = boot;
        w.evidence.session_view.policies[0].policy_sha256 = session;
        w.delivery.evidence_sha256 = w.evidence.sha256();
        w.sign();
        let (client, _, _, _) = client_of(w, Submission::Accepted, envd_answers());
        let created = client.create(&request(), &key(ACCESS)).await;
        let refused = [boot, session] != [applied; 2];
        assert_eq!(
            created.err(),
            refused.then_some(Error::Unverified("appraisal view"))
        );
    }
}

/// Extensions X12: the views of a replacement are held to the same rule as those of the delivery:
/// each names the proved selection and a policy of its code, never an empty list.
#[tokio::test]
async fn a_replacement_view_without_the_applied_policy_is_refused() {
    let none = AppraisalView {
        policies: vec![],
        ..view()
    };
    let mut other = view();
    other.policies[0].policy_sha256 = [9; 32];
    let cases = [
        (view(), view(), false),
        (none.clone(), view(), true),
        (view(), none, true),
        (other.clone(), view(), true),
        (view(), other, true),
    ];
    for (boot_view, session_view, refused) in cases {
        let mut w = world();
        let mut replacement = rekey(&w, 1, w.delivery.sha256(), [0x71; 32]);
        let e = &mut replacement.evidence;
        e.authorization.boot_view = boot_view;
        e.authorization.session_view = session_view;
        e.parent_signature = key(PARENT).sign(&e.authorization.sha256()).to_bytes();
        replacement.record.evidence_sha256 = e.sha256();
        replacement.signature = key(ACCOUNTING)
            .sign(&replacement.record.sha256())
            .to_bytes();
        let events = [
            created(&w.order),
            vec![w.delivered(), w.rekeyed(&replacement)],
        ]
        .concat();
        w.rekeys = vec![replacement];
        let order = w.order.clone();
        let (client, chain, _, opens) = client_of(w, Submission::Accepted, envd_answers());
        *opens.spki.lock().unwrap() = [0x71; 32];
        chain.state.lock().unwrap().visible = events;
        assert_eq!(
            client.connect(&order, &key(ACCESS)).await.err(),
            refused.then_some(Error::Unverified("appraisal view"))
        );
    }
}

/// S3: a late archived verifier row can precede the last cursor; a subsequent
/// read that omits an already proved row fails closed, without forgetting it.
#[tokio::test]
async fn authority_read_recovers_late_rows_and_refuses_regression() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let verifier = snp_verifier();
    let mut later = fx::code_selected(&verifier, &[0x61; 32], &[0x62; 32]);
    later.lt = "100".into();
    let mut earlier = fx::code_selected(&verifier, &[0x63; 32], &[0x64; 32]);
    earlier.lt = "99".into();
    chain.state.lock().unwrap().verifier_more = vec![later.clone()];
    assert_eq!(
        client.proved_current(&verifier, None).await.unwrap(),
        vec![initial_selection(), later.clone()]
    );
    chain.state.lock().unwrap().verifier_more = vec![earlier.clone(), later.clone()];
    assert_eq!(
        client.proved_current(&verifier, None).await.unwrap(),
        vec![initial_selection(), earlier.clone(), later.clone()]
    );
    chain.state.lock().unwrap().verifier_more = vec![earlier.clone()];
    assert_eq!(
        client.proved_current(&verifier, None).await,
        Err(Error::Unverified("incomplete authority view"))
    );
    chain.state.lock().unwrap().verifier_more = vec![earlier, later];
    assert_eq!(
        client.proved_current(&verifier, None).await.unwrap().len(),
        3
    );
}

/// S3: a previously observed CLOSED cannot disappear and authorize connecting
/// to the old active lease when the Block Manager's next view regresses.
#[tokio::test]
async fn a_closed_order_cannot_regress_to_active() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepare(&release(), &request()).unwrap();
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    assert!(client.kill(&order).await.is_ok());
    chain.state.lock().unwrap().visible.pop();
    assert_eq!(
        client.connect(&order, &key(ACCESS)).await.err(),
        Some(Error::Unverified("incomplete authority view"))
    );
}

mod first_transfer;
mod inference_return;
mod named_sources;
mod order_and_upload;
mod replacement;

/// No answer of the network or of the sandbox.
mod silence;
