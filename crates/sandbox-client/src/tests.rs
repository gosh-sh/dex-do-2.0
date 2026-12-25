//! The customer client against a proven chain double and a supervisor double that holds the
//! daughter's keys (GOSH Sandbox §§2, 4-5; Interfaces §§4.2-4.4, 5).

use crate::connection::{Connector, Exchange};
use crate::envd::{envelope, Outcome, Output};
use crate::lifecycle::{
    observe, observe_lease, verified_delivery, verified_delivery_of, Lifecycle,
};
use crate::order::{prepare, Features, Prepared, Request};
use crate::sandbox::{Chain, Client};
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
use std::sync::{Arc, Mutex};
use tee_event_proof::{Event, EventField, Inbound};
use tee_miner_verifier as verifier;
use tee_seller::sandbox::{Closed, Outcome as Submission};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

const CUSTOMER: u8 = 1;
const ACCESS: u8 = 2;
const ACCOUNTING: u8 = 3;
const PARENT: u8 = 0x31;
const DIRECT: u8 = 0x41;
const SELLER: u8 = 0x61;
const RELEASE_ID: [u8; 32] = [6; 32];
const SPKI: [u8; 32] = [13; 32];
const ENDS_AT: u64 = 4_000_000_000;

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sandbox_records::sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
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

fn request() -> Request {
    Request {
        customer_pubkey: public(CUSTOMER),
        access_key: public(ACCESS),
        profile: profile(),
        minutes: 60,
        price_per_minute: 5,
        native_fees: 7,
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
    sbc3::wallet(&r.network, &r.market_package_vector, &public(CUSTOMER)).unwrap()
}

fn seller_wallet() -> A64 {
    let r = release();
    sbc3::wallet(&r.network, &r.market_package_vector, &public(SELLER)).unwrap()
}

fn split(a: &A64) -> ([u8; 32], [u8; 32]) {
    (a[..32].try_into().unwrap(), a[32..].try_into().unwrap())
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
        time: 1_000,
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
    }
}

/// An `AvmDeployBody` of committed code (acki-nacki bce992d7 `specs/avm-vm/avm-contracts.md`).
fn deploy_body(order: &Prepared) -> Vec<u8> {
    let r = release();
    let mut b = b"ACDP".to_vec();
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    for f in [
        &r.order_selected_code_id,
        &r.order_package,
        &r.order_code_hash,
        &r.order_descriptor_hash,
        &public(CUSTOMER),
        &order.init_hash,
        &[0; 32],
        &[0; 32],
    ] {
        b.extend_from_slice(f);
    }
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(order.salt.len() as u16).to_le_bytes());
    b.extend_from_slice(&(order.init_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 16]);
    assert_eq!(b.len(), 288);
    b.extend_from_slice(&order.salt);
    b.extend_from_slice(&order.init_bytes);
    b
}

fn created(order: &Prepared) -> (Event, Inbound) {
    let a = order.address;
    let event = event(
        &a,
        tee_seller::sandbox::ORDER_CREATED,
        vec![hex::encode(a), hex::encode(release().order_package)],
        vec![
            field("rent", "u128", &order.rent.to_string()),
            field("terms_sha256", "data", &hex::encode(order.terms_sha256)),
        ],
    );
    let inbound = Inbound {
        hash: [0xaa; 32],
        source: None,
        destination: split(&a),
        signer: Some(public(CUSTOMER)),
        method_id: 0,
        deploy: true,
        body: deploy_body(order),
        event_index: 1,
    };
    (event, inbound)
}

fn registration() -> Registration {
    let mut r = [0u8; sbc3::REGISTRATION_LEN];
    r[..32].copy_from_slice(&public(PARENT));
    r[32..64].copy_from_slice(&[0x22; 32]);
    r[105..].copy_from_slice(&u64::MAX.to_le_bytes());
    Registration(r)
}

fn origin() -> Origin {
    Origin::parse("https://203.0.113.7:8700").unwrap()
}

#[path = "../../../tests/sandbox/synthetic_daughter.rs"]
mod synthetic;

use tee_seller::method_id;
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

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
fn k3_facts() -> Vec<fx::Proved> {
    let mut e = vec![fx::daughter_admitted(
        &k3(),
        &RELEASE_ID,
        &sha256(&manifest()),
        "snp",
        Some(MINER),
    )];
    e.extend(fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]));
    e
}

/// The K1 SNP verifier contract of the release and its proved code selection (K4): never
/// upgraded, so its initial selection, the `avm.account.init` of its deploy (Extensions X12).
fn snp_verifier() -> A64 {
    tee_seller::daughter_chain::verifier(&release(), "snp").unwrap()
}

fn initial_selection() -> fx::Proved {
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
    let at = |(e, i): &fx::Proved| tee_seller::daughter_chain::checkpoint(e, i).unwrap();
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
            policy_sha256: [0x5f; 32],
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
        parent_addresses: Vec::new(),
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
        endpoint: origin(),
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
            aux: public(SELLER),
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

    fn delivered(&self) -> (Event, Inbound) {
        let a = self.order.address;
        let w = seller_wallet();
        let event = event(
            &a,
            tee_seller::sandbox::LEASE_DELIVERED,
            vec![hex::encode(a)],
            vec![
                field("data_sha256", "data", &hex::encode(sha256(&self.opening()))),
                field("ends_at", "u64", &ENDS_AT.to_string()),
                field("rent", "u128", &self.order.rent.to_string()),
                field(
                    "seller_wallet",
                    "address",
                    &format!("{}:{}", hex::encode(&w[..32]), hex::encode(&w[32..])),
                ),
                field("starts_at", "u64", "2000"),
            ],
        );
        let mut content = self.carrier().to_vec();
        let opening = self.opening();
        content.extend_from_slice(&(opening.len() as u32).to_le_bytes());
        content.extend_from_slice(&opening);
        let mut body = (content.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&content);
        let inbound = Inbound {
            hash: [0xbb; 32],
            source: Some(split(&w)),
            destination: split(&a),
            signer: None,
            method_id: tee_seller::method_id("stream.invoice"),
            deploy: false,
            body,
            event_index: 0,
        };
        (event, inbound)
    }

    fn closed(&self, delivered: bool) -> (Event, Inbound) {
        let a = self.order.address;
        let event = event(
            &a,
            tee_seller::sandbox::LEASE_CLOSED,
            vec![hex::encode(a)],
            vec![
                field("closed_at", "u64", "3000"),
                field("delivered", "u64", &u64::from(delivered).to_string()),
                field("refund", "u128", "0"),
            ],
        );
        let inbound = Inbound {
            hash: [0xcc; 32],
            source: Some(split(
                &sbc3::wallet(
                    &[1; 32],
                    &[2; sandbox_records::sbc3::VECTOR_LEN],
                    &public(CUSTOMER),
                )
                .unwrap(),
            )),
            destination: split(&a),
            signer: None,
            method_id: tee_seller::method_id("sandbox.close"),
            deploy: false,
            // G12: the ABI bytes carrier of the canonical body `{}`.
            body: vec![2, 0, 0, 0, b'{', b'}'],
            event_index: 0,
        };
        (event, inbound)
    }

    /// M G11: the customer wallet's `tee.call.failed` of its `sandbox.close` to the order.
    fn close_failed(&self, status: u64, nonce: u64) -> (Event, Inbound) {
        let wallet = customer_wallet();
        let a = self.order.address;
        let event = event(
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
        );
        let inbound = Inbound {
            hash: [0xcd; 32],
            source: Some(split(&a)),
            destination: split(&wallet),
            signer: None,
            method_id: tee_seller::method_id("sandbox.close"),
            deploy: false,
            body: vec![0; 4],
            event_index: 0,
        };
        (event, inbound)
    }

    fn selected(&self) -> crate::lifecycle::VerifiedDelivery {
        let (event, inbound) = self.delivered();
        let delivered = tee_seller::sandbox::lease_delivered(&event, &self.order.address).unwrap();
        verified_delivery(&release(), &self.order, &delivered, &inbound).unwrap()
    }
}

// ---- §2: preflight before funding ----

#[test]
fn the_order_is_built_and_derived_before_funding() {
    let order = prepared();
    let r = release();
    assert_eq!(order.init.network, r.network);
    assert_eq!(order.init.terms.customer_pubkey, public(CUSTOMER));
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
    assert_eq!(order.principal, 300 + 7);
}

/// GOSH Sandbox §4 "Customer BYOP", Interfaces §2 Terms: the customer's BYOP selection is
/// bound by the committed Terms (and so by terms_sha256); it is off by default, and BYOP
/// together with native inference is refused before funding.
#[test]
fn byop_is_bound_by_terms_and_excludes_inference() {
    let base = prepared();
    assert!(!base.init.terms.byop);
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
    assert!(byop.init.terms.byop);
    assert!(String::from_utf8(byop.init_bytes.clone())
        .unwrap()
        .contains(r#""byop":true"#));
    assert_eq!(byop.terms_sha256, byop.init.terms.sha256());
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
    assert_eq!(p.init.terms.seller_wallet, seller_wallet());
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
    assert!(p.init.terms.referral_policy.covered);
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
        minutes: 0,
        ..request()
    };
    assert_eq!(prepare(&release(), &zero), Err(Error::Invalid));
    let overflow = Request {
        price_per_minute: u128::MAX,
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
    let events = [created(&w.order), w.delivered()];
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
        observe(&release(), &w.order, &[created(&w.order)]).unwrap(),
        Lifecycle::Pending
    );
    let closed = observe(
        &release(),
        &w.order,
        &[created(&w.order), w.delivered(), w.closed(true)],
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
    let (order, state) = observe_lease(&release(), &lease, &[created(&w.order)])
        .unwrap()
        .unwrap();
    assert_eq!((order, state), (w.order.verified(), Lifecycle::Pending));
    // The VM's `avm.account.init` of the deploy is the order's first event (seq 0), the created
    // event its second (§2; AVM effect materializer: the mandatory init event is seq 0).
    let (created_event, deploy) = created(&w.order);
    let mut init = event(&lease, "avm.account.init", vec![], vec![]);
    init.kind = "INTERNAL".into();
    init.seq = 0;
    let events = [
        (init.clone(), deploy.clone()),
        (created_event.clone(), deploy.clone()),
        w.delivered(),
    ];
    let Some((_, Lifecycle::Active(selected))) =
        observe_lease(&release(), &lease, &events).unwrap()
    else {
        panic!("not active");
    };
    assert_eq!(selected.delivery, w.delivery);
    assert_eq!(
        observe_lease(&release(), &lease, &[(init, deploy)]).unwrap(),
        None
    );
    // Another order's created event, or no created event before the delivery.
    assert!(observe_lease(&release(), &[0x52; 64], &[created(&w.order)]).is_err());
    assert_eq!(
        observe_lease(&release(), &lease, &[w.delivered()]).unwrap(),
        None
    );
}

#[test]
fn an_arbitrary_event_or_altered_delivery_is_refused() {
    let w = world();
    let refused = |delivered: (Event, Inbound)| {
        observe(&release(), &w.order, &[created(&w.order), delivered]).is_err()
    };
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
    assert!(observe(&release(), &w.order, &[created(&other)]).is_err());
    // The linked transaction is not the selected seller's stream.invoice to this order.
    let (e, mut i) = w.delivered();
    i.source = Some(([0x52; 32], [0x52; 32]));
    assert!(refused((e, i)));
    let (e, mut i) = w.delivered();
    i.method_id = tee_seller::method_id("sandbox.close");
    assert!(refused((e, i)));
    // The trailer is truncated or the length disagrees.
    let (e, mut i) = w.delivered();
    i.body.pop();
    assert!(refused((e, i)));
    // An altered Delivery byte breaks the digest.
    let (e, mut i) = w.delivered();
    let last = i.body.len() - 3;
    i.body[last] ^= 1;
    assert!(refused((e, i)));
    // A certificate not signed by the stamped parent.
    let (e, mut i) = w.delivered();
    i.body[4 + 121 + 140] ^= 1;
    assert!(refused((e, i)));
    // A digest other than the event's.
    let (mut e, i) = w.delivered();
    e.fields[0].value = Some("0d".repeat(32));
    assert!(refused((e, i)));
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
    let (mut e, i) = w.delivered();
    e.fields[2].value = Some("1".into());
    assert!(refused((e, i)));
    // A complete delivery whose seller is not the one the order's Terms select.
    let (e, i) = w.delivered();
    let delivered = tee_seller::sandbox::lease_delivered(&e, &w.order.address).unwrap();
    let mut order = w.order.verified();
    order.terms.seller_wallet = [0x52; 64];
    assert_eq!(
        verified_delivery_of(&release(), &order, &delivered, &i),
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
    let view = AppraisalView {
        decision_block: [0x63; 32],
        policies: vec![],
        admissions: vec![],
    };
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
        boot_view: view.clone(),
        session_view: view,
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
    let boot = boot(spki);
    let session = Session {
        boot_sha256: boot.sha256(),
        tls_spki_sha256: spki,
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
    let current = session::current_binding(
        &selected,
        &w.evidence,
        &[first.clone(), second.clone()],
        &platform(),
        None,
    )
    .unwrap();
    assert_eq!(current.tls_spki_sha256, [0x72; 32]);
    assert_eq!(
        session::current_binding(&selected, &w.evidence, &[], &platform(), None).unwrap(),
        w.delivery.manifest
    );
    // Skipped generation, wrong predecessor, wrong signer, a changed bound field.
    let check = |chain: &[RekeyOpening]| {
        session::current_binding(&selected, &w.evidence, chain, &platform(), None)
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
        operator: OPERATOR,
        module_wallet: sbc3::wallet(network, vector, &public(0x92)).unwrap(),
        code_store: k3(),
        nitro: tee_seller::daughter_chain::verifier(&r, "nitro").unwrap(),
        order_contract: sbc3::operator_order(network, vector, &OPERATOR).unwrap(),
        ordering: key(ORDERING),
        ordering_wallet: sbc3::wallet(network, vector, &public(ORDERING)).unwrap(),
        module: key(0x92),
        order: 7,
        provider: 2,
        release_id: RELEASE_ID,
        module_release_id: [0x22; 32],
        generation: 3,
        lease: prepared().address,
        seller_pubkey: public(SELLER),
        machine_id_sha256: [0x94; 32],
        hw_identity: synthetic::hw_identity(),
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
    r7: Vec<fx::Proved>,
    k3: Vec<fx::Proved>,
    nitro: Vec<fx::Proved>,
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
    let at = tee_seller::daughter_chain::checkpoint(&facts.nitro[1].0, &facts.nitro[1].1).unwrap();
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
        &a,
        Some(&m),
    )
    .unwrap();
    assert_eq!(current.tls_spki_sha256, [0x71; 32]);
    // No recheck, or a locator that names no proved recheck of this Boot.
    let check =
        |o: RekeyOpening| session::current_binding(&selected, &w.evidence, &[o], &a, Some(&m));
    assert!(check(rekey_with(None)).is_err());
    let elsewhere =
        tee_seller::daughter_chain::checkpoint(&facts.nitro[0].0, &facts.nitro[0].1).unwrap();
    assert!(check(rekey_with(Some(elsewhere))).is_err());
    // A recheck on the direct route.
    let dw = world();
    let plain = rekey(&dw, 1, dw.delivery.sha256(), [0x71; 32]);
    let e = plain.evidence;
    let direct = rekey_of(&dw, 1, dw.delivery.sha256(), e.boot, e.session, Some(at));
    let chain = [direct];
    assert!(
        session::current_binding(&dw.selected(), &dw.evidence, &chain, &platform(), None).is_err()
    );
}

// ---- The full client flow against doubles ----

#[derive(Default)]
struct ChainState {
    visible: Vec<(Event, Inbound)>,
    funds: Vec<(A64, u128)>,
    deploys: usize,
    closes: usize,
    /// The outcomes of the next deploys; `Accepted` when none is queued.
    deploy_outcomes: Vec<Submission>,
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
    /// The public key of the customer wallet key; `CUSTOMER`'s when unset.
    wallet: Option<[u8; 32]>,
    /// The status with which the order refuses the customer's close, if it does.
    close_refusal: Option<u64>,
    /// M G11: the refusal names the close's W1 ingress nonce, not its method.
    refusal_nonce: bool,
    /// The customer wallet's `tee.call.failed` rows.
    failures: Vec<(Event, Inbound)>,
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
    /// The time of the newest block, seconds; the synthetic evidence's time when unset.
    block_time: Option<u64>,
    /// Proved K3 facts and SNP verifier events beyond the admission and the selection.
    k3_more: Vec<(Event, Inbound)>,
    verifier_more: Vec<(Event, Inbound)>,
    /// The module route's K3 facts in place of the direct route's, and the events of its other
    /// contracts.
    module_k3: Option<Vec<(Event, Inbound)>>,
    module_more: Vec<(A64, Vec<(Event, Inbound)>)>,
}

struct FakeChain {
    world: World,
    fund: Submission,
    state: Mutex<ChainState>,
}

#[async_trait]
impl Chain for Arc<FakeChain> {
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
        s.visible.push(created(order));
        if s.delivery_at_read.is_none() {
            s.visible.push(self.world.delivered());
        }
        (Submission::Accepted, None)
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
        match (s.close_refusal, s.refusal_nonce) {
            (Some(status), false) => s.failures.push(self.world.close_failed(status, nonce)),
            (Some(status), true) => {
                // Another call's refusal first: it is not this close's outcome.
                s.failures
                    .push(self.world.close_failed(status + 1, nonce + 100));
                s.failures.push(self.world.close_failed(status, nonce));
            }
            (None, _) => s.visible.push(self.world.closed(true)),
        }
        (Submission::Accepted, Some(nonce), None)
    }
    async fn events(
        &self,
        _order: &A64,
        after: Option<String>,
    ) -> crate::Result<(Vec<(Event, Inbound)>, Option<String>)> {
        let mut s = self.state.lock().unwrap();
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
    async fn proved(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> crate::Result<(Vec<(Event, Inbound)>, Option<String>)> {
        self.state
            .lock()
            .unwrap()
            .proved_after
            .push((*account, after.clone()));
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
            .filter(|(e, _)| name.is_none_or(|n| e.event_name == n))
            .collect();
        let from: usize = after.map_or(0, |a| a.parse().unwrap());
        Ok((all[from..].to_vec(), Some(all.len().to_string())))
    }
    async fn account(&self, address: &A64) -> crate::Result<crate::sandbox::Account> {
        use crate::sandbox::Account;
        let mut s = self.state.lock().unwrap();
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
        Ok(self
            .state
            .lock()
            .unwrap()
            .block_time
            .unwrap_or(synthetic::NOW))
    }
    fn block_production(&self) -> std::time::Duration {
        self.state.lock().unwrap().period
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
}

/// The daughter supervisor double, holding the original evidence and the daughter's live key.
struct Supervisor {
    world: World,
    spki: [u8; 32],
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
                let live = opening_on(
                    &self.world.delivery.manifest,
                    sbc3::STAGE_SESSION,
                    challenge,
                    self.world.evidence.module.is_some(),
                );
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
                        tls_spki_sha256: SPKI,
                        challenge: [0x99; 32],
                    };
                    seen.access_challenge = Some(access.challenge);
                    let live = seen.live.clone().unwrap();
                    let w = &self.world;
                    return Some((
                        200,
                        json_object(|o| {
                            access.encode(o.key("access"));
                            canon::hex(o.key("certificate"), &w.carrier());
                            canon::hex(o.key("current_binding_sha256"), &w.delivery.sha256());
                            canon::dec(o.key("current_generation"), 0u64);
                            w.delivery.encode(o.key("delivery"));
                            canon::hex(o.key("evidence_sha256"), &w.evidence.sha256());
                            canon::hex(o.key("live_sha256"), &live.sha256());
                        }),
                    ));
                }
                // Extensions X12.1: the read of the original evidence.
                if body
                    == session::read_request(
                        &Scope {
                            lease: self.world.order.address,
                            delivery_sha256: self.world.delivery.sha256(),
                        },
                        "delivery",
                        0,
                    )
                {
                    return Some((200, self.world.evidence.to_canonical()));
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
                    json_object(|o| canon::hex(o.key("access_token"), &[0x7a; 32])),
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
    async fn open(&self, origin: &Origin) -> crate::Result<Box<dyn Exchange>> {
        self.origins.lock().unwrap().push(*origin);
        Ok(Box::new(Supervisor {
            world: self.world.clone(),
            spki: *self.spki.lock().unwrap(),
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

#[tokio::test]
async fn create_funds_once_verifies_the_delivery_and_obtains_the_token() {
    let (client, chain, seen, opens) = client(Submission::Accepted, envd_answers());
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    {
        let s = chain.state.lock().unwrap();
        assert_eq!(s.funds, vec![(prepared().address, 307)]);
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
        let d = module_delivery();
        let (boot, r) = (module_boot(&d, SPKI), release());
        let mut facts = ModuleFacts::of(&d, &boot);
        // The `nitro_epoch` of the module's W4 registration stamp.
        facts.nitro[0].1.body[64..72].copy_from_slice(&u64::to_le_bytes(nitro_epoch));
        let m = facts.module(&r, &boot).unwrap();
        let w = world_of(boot.clone(), &d.ordering, Some(located(&m)));
        let (mut client, chain, _, _) = client_of(w, Submission::Accepted, envd_answers());
        let (snp, snp_hash) = policy_wasm(synthetic::vcek_trust(), 0, false);
        let (nitro, nitro_hash) = fx::policy_wasm("nitro:*:*", effective_at, critical);
        client.nitro_verifier_wasms = vec![if opens { nitro } else { snp.clone() }];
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
                s.balance.insert(order.address, order.principal - 1);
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

/// M 3.1: the order is read once per block production time while the client waits for the
/// delivery, not back to back.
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
    // a block production time between the reads of one wait.
    assert_eq!(chain.state.lock().unwrap().reads, 5);
    assert!(start.elapsed() >= 2 * period);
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
    assert_eq!(afters, [None, None]);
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
    assert_eq!(info.endpoint, Some(origin()));
    let closed = client.kill(&order).await.unwrap();
    assert_eq!(
        closed,
        Closed {
            delivered: true,
            closed_at: 3000,
            refund: 0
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

#[allow(dead_code)]
#[path = "../examples/rent_on_network.rs"]
mod rent_on_network;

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
    let prepare_with = |minutes: u64| {
        move |saved: &rent_on_network::Saved| {
            let access_key = SigningKey::from_bytes(&saved.access_key);
            let request = Request {
                nonce: saved.nonce,
                access_key: access_key.verifying_key().to_bytes(),
                minutes,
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
async fn a_customer_key_other_than_the_wallet_key_funds_nothing() {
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
        s.visible.push(created(&order));
        s.visible.push(landed.world.delivered());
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
    let (a, b) = tokio::join!(client.proved(&k3, None), client.proved(&k3, None));
    let n = k3_facts().len();
    assert_eq!((a.unwrap().len(), b.unwrap().len()), (n, n));
    assert_eq!(client.proved(&k3, None).await.unwrap().len(), n);
}

/// GOSH Sandbox §2, §5: a native inference order carries the customer's recovery key and policy in
/// its committed Terms, so terms_sha256 and the order address bind them.
#[test]
fn an_inference_request_commits_its_recovery_key_and_policy() {
    let r = inference_request();
    let p = prepare(&release(), &r).unwrap();
    assert_eq!(p.init.terms.inference, r.inference);
    assert!(!p.init.terms.referral_policy.covered);
    assert_ne!(p.address, prepared().address);
    assert_eq!(p.rent, prepared().rent);
}

fn inference_session(seed: &[u8; 32], capsule: &[u8; sbc3::CAPSULE_LEN]) -> Session {
    let mut m = prepared_session();
    m.inference = Some(SessionInference {
        buyer_wallet_pubkey: SigningKey::from_bytes(seed).verifying_key().to_bytes(),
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
        endpoint: Origin::parse("https://192.0.2.1:8700").unwrap(),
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
        sbc3::wallet(&r.network, &r.market_package_vector, &pubkey).unwrap()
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
    wrong_key.inference.as_mut().unwrap().buyer_wallet_pubkey = public(9);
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

/// Interfaces §4.3 buyer_wallet_init: only the VM's account Init of the exact canonical K1 wallet
/// of the Session buyer key, from its external deploy signed with that key.
#[test]
fn the_buyer_wallet_init_is_the_external_deploy_of_the_session_key() {
    use crate::lifecycle::{buyer_wallet_init, ACCOUNT_INIT};
    let r = release();
    let buyer = public(0x71);
    let wallet = sbc3::wallet(&r.network, &r.market_package_vector, &buyer).unwrap();
    let mut init = event(&wallet, ACCOUNT_INIT, vec![], vec![]);
    init.block_id = hex::encode([0xb1; 32]);
    init.tx_hash = hex::encode([0xc1; 32]);
    let inbound = Inbound {
        hash: [0; 32],
        source: None,
        destination: (
            wallet[..32].try_into().unwrap(),
            wallet[32..].try_into().unwrap(),
        ),
        signer: Some(buyer),
        method_id: 0,
        deploy: true,
        body: Vec::new(),
        event_index: 4,
    };
    let expected = Some(Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 4,
    });
    assert_eq!(
        buyer_wallet_init(&r, &buyer, &[(init.clone(), inbound.clone())]),
        expected
    );
    for bad in [
        Inbound {
            signer: Some(public(0x72)),
            ..inbound.clone()
        },
        Inbound {
            deploy: false,
            ..inbound.clone()
        },
        Inbound {
            source: Some(([1; 32], [2; 32])),
            ..inbound.clone()
        },
    ] {
        assert_eq!(buyer_wallet_init(&r, &buyer, &[(init.clone(), bad)]), None);
    }
    let other = event(&[3; 64], ACCOUNT_INIT, vec![], vec![]);
    assert_eq!(
        buyer_wallet_init(&r, &buyer, &[(other, inbound.clone())]),
        None
    );
    let named = Event {
        event_name: "tee.other".into(),
        ..init
    };
    assert_eq!(buyer_wallet_init(&r, &buyer, &[(named, inbound)]), None);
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

/// S3: a late archived verifier row can precede the last cursor; a subsequent
/// read that omits an already proved row fails closed, without forgetting it.
#[tokio::test]
async fn authority_read_recovers_late_rows_and_refuses_regression() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let verifier = snp_verifier();
    let mut later = fx::code_selected(&verifier, &[0x61; 32], &[0x62; 32]);
    later.0.lt = "100".into();
    let mut earlier = fx::code_selected(&verifier, &[0x63; 32], &[0x64; 32]);
    earlier.0.lt = "99".into();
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
