//! `TEE_Market.md` K3, R2, R7; GOSH Sandbox §§2-4, Interfaces §3, Extensions X3, X14: the module
//! reads the facts of a daughter order only from proved K3, R7, R2 and buyer order events, against
//! the packaged manifest and its admitted NetworkRelease; a foreign, unadmitted or
//! profile-mismatched order never starts provisioning.

use crate::daughter::{self, BuyerOrder, Gate};
use crate::daughter_chain::{facts, Read, ORDERED, ORDER_ADMITTED, RELEASE_ADMITTED};
use crate::orders::DeployOrder;
use crate::PackagedManifest;
use ed25519_dalek::SigningKey;
use sandbox_records::crypto::sha256;
use sandbox_records::{
    sbc3, Artifacts, DaughterManifest, Launch, NetworkRelease, OrderInit, Profile, ProfileEntry,
    Record, ReferralPolicy, Source, Terms,
};
use serde_json::Value;
use std::collections::BTreeMap;
use tee_seller::method_id;
use tee_seller::sandbox::{self, Event, EventField, Inbound, Purchase, VerifiedOrder};

#[path = "../../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

const RELEASE: [u8; 32] = [0x71; 32];
const MODULE: [u8; 32] = [0x61; 32];
const GENERATION: u64 = 4;
const OPERATOR: [u8; 32] = [0x81; 32];
const TENANT: [u8; 32] = [0x91; 32];
const NAME: &str = "dummy";
const CODE_STORE: [u8; 64] = [0x0c; 64];
const MULTISIG: [u8; 64] = [0x0e; 64];
const NOW: u64 = 1_000;
const ARTIFACT: &[u8] = b"daughter uki";
const NONCE: [u8; 32] = [9; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn order_contract() -> [u8; 64] {
    let r = release();
    sbc3::operator_order(&r.network, &r.market_package_vector, &OPERATOR).unwrap()
}

/// The manifest's hosting profile of the order (Extensions X3).
fn hosting_profile(route: sandbox_records::Route) -> sandbox_records::HostingProfile {
    sandbox_records::HostingProfile {
        provider_id: NAME.into(),
        route,
        platform: "snp".into(),
        launch: "uki".into(),
        adapter_release_id: [0x41; 32],
        artifact_release_ids: vec![RELEASE],
        api_manifest_sha256: [0x42; 32],
    }
}

/// H(HostingProfile) of the order's module-route profile.
fn profile_sha256() -> [u8; 32] {
    hosting_profile(sandbox_records::Route::Module).sha256()
}

fn packaged() -> PackagedManifest {
    packaged_with(hosting_profile(sandbox_records::Route::Module))
}

fn packaged_with(hosting: sandbox_records::HostingProfile) -> PackagedManifest {
    let manifest = DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: RELEASE,
        launch: Launch::Uki {
            image_sha256: sha256(ARTIFACT),
            measurements: b"{}".to_vec(),
            vlek_miner_release: None,
        },
        service_binding: release().service_binding(),
        source: Source {
            snapshot_hash: [5; 32],
            build_inputs_sha256: [6; 32],
        },
        build_evidence_sha256: [7; 32],
        hosting_profiles: vec![hosting],
        profiles: vec![ProfileEntry {
            profile: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [9; 32],
                runsc_sha256: [10; 32],
                enforcement_sha256: [11; 32],
            },
        }],
    };
    PackagedManifest {
        manifest_sha256: manifest.sha256(),
        manifest,
        artifact: ARTIFACT.to_vec(),
    }
}

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

/// The buyer's funded order, whose Terms select the seller wallet of `seller`.
fn terms(seller: u8) -> Terms {
    let r = release();
    Terms {
        customer_pubkey: key(1).verifying_key().to_bytes(),
        profile: profile(),
        minutes: 60,
        price_per_minute: 5,
        access_key: key(2).verifying_key().to_bytes(),
        byop: false,
        seller_wallet: r
            .seller_wallet(&key(seller).verifying_key().to_bytes())
            .unwrap(),
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

/// An `AvmDeployBody` of the committed order code with `init` (acki-nacki bce992d7
/// `specs/avm-vm/avm-contracts.md`, Deploy Body Binary Layout), and the order's address.
fn deploy(init: &[u8]) -> (Vec<u8>, [u8; 64], [u8; 32]) {
    let r = release();
    let owner = key(1).verifying_key().to_bytes();
    let init_hash = *blake3::hash(init).as_bytes();
    let salt = sbc3::order_salt(&NONCE);
    let mut b = b"ACDP".to_vec();
    b.extend_from_slice(&[0; 4]);
    for field in [
        &r.order_selected_code_id,
        &r.order_package,
        &r.order_code_hash,
        &r.order_descriptor_hash,
        &owner,
        &init_hash,
        &[0; 32],
        &[0; 32],
    ] {
        b.extend_from_slice(field);
    }
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    b.extend_from_slice(&(init.len() as u32).to_le_bytes());
    b.extend_from_slice(&[0; 16]);
    assert_eq!(b.len(), 288);
    b.extend_from_slice(&salt);
    b.extend_from_slice(init);
    let address = sbc3::order_address(&r.order_package, &owner, &NONCE, &init_hash);
    (b, address, init_hash)
}

/// The proved `tee.sandbox.order_created` of the buyer order and its inbound deploy.
fn created(terms: &Terms) -> (VerifiedOrder, (Event, Inbound)) {
    let r = release();
    let init = OrderInit {
        network: r.network,
        market_package_vector: r.market_package_vector,
        terms: terms.clone(),
    }
    .to_canonical();
    let (body, order, init_hash) = deploy(&init);
    let field = |name: &str, kind: &str, value: String| EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value),
    };
    let event = Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "aa".repeat(32),
        lt: "7".into(),
        time: 1_000,
        seq: 1,
        kind: "EXTERNAL".into(),
        event_class: method_id(sandbox::ORDER_CREATED).to_string(),
        event_name: sandbox::ORDER_CREATED.into(),
        topics: vec![hex::encode(order), hex::encode(r.order_package)],
        fields: vec![
            field("rent", "u128", terms.rent().unwrap().to_string()),
            field("terms_sha256", "data", hex::encode(terms.sha256())),
        ],
    };
    let inbound = Inbound {
        hash: [0xaa; 32],
        source: None,
        destination: (
            order[..32].try_into().unwrap(),
            order[32..].try_into().unwrap(),
        ),
        signer: Some(key(1).verifying_key().to_bytes()),
        method_id: 0,
        deploy: true,
        body,
        event_index: 0,
    };
    let verified = VerifiedOrder {
        order,
        terms: terms.clone(),
        terms_sha256: terms.sha256(),
        rent: terms.rent().unwrap(),
        nonce: NONCE,
        init_hash,
    };
    assert_eq!(sandbox::verify(&event, &inbound, &r).err(), None);
    (verified, (event, inbound))
}

/// One test chain: the K3 admission of the packaged manifest, the R7 association, the R2 order
/// of seller 3 for the buyer order of `buyer_seller`, and that buyer order's events.
struct Chain {
    k3: Vec<(Event, Inbound)>,
    orders: Vec<(Event, Inbound)>,
    leases: BTreeMap<[u8; 64], Vec<(Event, Inbound)>>,
    ordering_wallet: [u8; 64],
}

fn admission(manifest_sha256: [u8; 32], network_release: &NetworkRelease) -> (Event, Inbound) {
    let fields = [
        fx::data("manifest_sha256", &manifest_sha256),
        fx::data("platform", b"snp"),
        fx::data("release_id", &RELEASE),
    ];
    let opening: Value = serde_json::from_slice(&network_release.to_canonical()).unwrap();
    let manifest: Value = serde_json::from_slice(&packaged().manifest.to_canonical()).unwrap();
    let body = serde_json::json!({
        "release_id": hex::encode(RELEASE),
        "platform": "snp",
        "manifest_sha256": hex::encode(manifest_sha256),
        "manifest": manifest,
        "network_release": opening,
    });
    (
        fx::event(&CODE_STORE, RELEASE_ADMITTED, &fields, 1),
        fx::internal(
            &MULTISIG,
            &CODE_STORE,
            "code_store.add_daughter",
            fx::abi(&body),
        ),
    )
}

fn association(profile: [u8; 32], name: &str) -> (Event, Inbound) {
    let c = order_contract();
    let binding = sha256(&release().service_binding().to_canonical());
    let fields = [
        fx::data("hosting_profile_sha256", &profile),
        fx::num("module_generation", GENERATION),
        fx::data("module_release_id", &MODULE),
        fx::data("provider_name", name.as_bytes()),
        fx::data("release_id", &RELEASE),
        fx::data("service_binding_sha256", &binding),
    ];
    let body = serde_json::json!({});
    (
        fx::event(&c, ORDER_ADMITTED, &fields, 2),
        fx::internal(
            &CODE_STORE,
            &c,
            "miner.order.admit_daughter",
            fx::abi(&body),
        ),
    )
}

fn chain(buyer_seller: u8) -> Chain {
    let r = release();
    let c = order_contract();
    let terms = terms(buyer_seller);
    let (verified, created) = created(&terms);
    let ordering = key(5).verifying_key().to_bytes();
    let ordering_wallet = sbc3::wallet(&r.network, &r.market_package_vector, &ordering).unwrap();
    let purchase = Purchase {
        operator: OPERATOR,
        order: 1,
        provider: 3,
        provider_name: NAME.into(),
        hosting_profile_sha256: profile_sha256(),
        tenant_sha256: TENANT,
        release_id: RELEASE,
        module_release_id: MODULE,
        module_generation: GENERATION,
        price: 10,
    };
    let (_, call) = sandbox::daughter_order(&r, &verified, &purchase, &key(3), &ordering).unwrap();
    let service = sandbox::service_address(&r, &key(3).verifying_key().to_bytes()).unwrap();
    let inbound = fx::internal(
        &ordering_wallet,
        &c,
        "miner.order.order",
        fx::abi(&call.body),
    );
    let deploy_order = fx::event(
        &c,
        "deploy.order",
        &[
            fx::data("name", NAME.as_bytes()),
            fx::num("order", 1),
            ("price".into(), "u128", "10".into()),
            fx::num("provider", 3),
            fx::data("release_id", &RELEASE),
            fx::data("wallet", &ordering_wallet),
        ],
        3,
    );
    let ordered = fx::event(
        &c,
        ORDERED,
        &[
            fx::num("module_generation", GENERATION),
            fx::data("module_release_id", &MODULE),
            fx::num("order", 1),
            fx::num("provider", 3),
            fx::data("release_id", &RELEASE),
            fx::data("service", &service),
            fx::data("wallet", &ordering_wallet),
        ],
        3,
    );
    Chain {
        k3: vec![admission(packaged().manifest_sha256, &r)],
        orders: vec![
            association(profile_sha256(), NAME),
            (deploy_order, inbound.clone()),
            (ordered, inbound),
        ],
        leases: BTreeMap::from([(verified.order, vec![created])]),
        ordering_wallet,
    }
}

fn read(chain: &Chain) -> Vec<daughter::Facts> {
    read_packaged(chain, &packaged())
}

fn read_packaged(chain: &Chain, packaged: &PackagedManifest) -> Vec<daughter::Facts> {
    let c = order_contract();
    facts(
        &Read {
            code_store: &CODE_STORE,
            order_contract: &c,
            vector: &release().market_package_vector,
            k3: &chain.k3,
            orders: &chain.orders,
            leases: &chain.leases,
        },
        std::slice::from_ref(packaged),
        NOW,
    )
}

fn gate(chain: &Chain, facts: &daughter::Facts) -> Gate {
    let event = DeployOrder {
        order_contract: order_contract(),
        order: 1,
        wallet: chain.ordering_wallet,
        provider: NAME.into(),
        release_id: RELEASE,
    };
    daughter::gate(facts, &event, &MODULE, Some(TENANT))
}

#[test]
fn an_admitted_order_of_the_fixed_seller_starts() {
    let chain = chain(3);
    let read = read(&chain);
    assert_eq!(read.len(), 1);
    let f = &read[0];
    assert!(f.admitted && !f.retired);
    assert_eq!(f.serving, Some((MODULE, GENERATION)));
    assert_eq!(f.order.hosting_profile_sha256, profile_sha256());
    assert_eq!(f.order.provider_name, NAME);
    assert!(
        matches!(f.buyer, BuyerOrder::Pending { seller_wallet, .. } if seller_wallet == f.seller_wallet)
    );
    assert_eq!(gate(&chain, f), Gate::Start);
}

#[test]
fn a_profile_or_provider_mismatched_order_is_refused() {
    for (profile, name) in [([0x59; 32], NAME), (profile_sha256(), "other")] {
        let mut chain = chain(3);
        chain.orders[0] = association(profile, name);
        let read = read(&chain);
        assert!(!read[0].admitted);
        assert_eq!(gate(&chain, &read[0]), Gate::Refused);
    }
}

#[test]
fn an_order_whose_profile_is_not_a_module_profile_of_the_manifest_is_refused() {
    // The manifest's only module profile is another one than the order's.
    let mut other = hosting_profile(sandbox_records::Route::Module);
    other.adapter_release_id = [0x43; 32];
    let p = packaged_with(other);
    let mut chain = chain(3);
    chain.k3 = vec![admission(p.manifest_sha256, &release())];
    let read = read_packaged(&chain, &p);
    assert_eq!(read.len(), 1);
    assert!(!read[0].admitted);
    assert_eq!(gate(&chain, &read[0]), Gate::Refused);
}

#[test]
fn an_order_without_r7_association_is_refused() {
    let mut chain = chain(3);
    chain.orders.remove(0);
    let read = read(&chain);
    assert!(!read[0].admitted);
    assert_eq!(gate(&chain, &read[0]), Gate::Refused);
}

#[test]
fn an_order_for_a_foreign_seller_is_refused() {
    // The buyer order selected seller 4; the R2 order was signed by seller 3.
    let chain = chain(4);
    let read = read(&chain);
    assert_eq!(gate(&chain, &read[0]), Gate::Refused);
}

#[test]
fn an_unproved_or_unadmitted_release_yields_no_facts() {
    // A forged authorization.
    let mut forged = chain(3);
    let (_, inbound) = &mut forged.orders[2];
    let mut body: Value = serde_json::from_slice(&inbound.body[4..]).unwrap();
    body["authorization"] = Value::String(hex::encode([0x11; 64]));
    inbound.body = fx::abi(&body);
    assert!(read(&forged).is_empty());
    // K3 admitted another manifest.
    let mut other = chain(3);
    other.k3 = vec![admission([0x22; 32], &release())];
    assert!(read(&other).is_empty());
    // A NetworkRelease opening that is not the manifest's.
    let mut opening = chain(3);
    let mut r = release();
    r.order_code_hash = [0x33; 32];
    opening.k3 = vec![admission(packaged().manifest_sha256, &r)];
    assert!(read(&opening).is_empty());
    // No K3 admission.
    let mut none = chain(3);
    none.k3.clear();
    assert!(read(&none).is_empty());
}

#[test]
fn an_unread_buyer_order_is_unknown() {
    let mut chain = chain(3);
    chain.leases.clear();
    assert_eq!(read(&chain)[0].buyer, BuyerOrder::Unknown);
}

/// Extensions X14: the bundle's `daughters` entries are the exact manifest and the launch
/// artifact it hashes, unique and sorted by release.
#[test]
fn packaged_daughters_are_the_exact_manifest_and_artifact() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let entry = |manifest: &[u8], artifact: &[u8]| serde_json::json!({"manifest": STANDARD.encode(manifest), "artifact": STANDARD.encode(artifact)});
    let parse = |entries: Vec<Value>| {
        let entries: Vec<crate::runtime::PackagedDaughter> =
            serde_json::from_value(Value::Array(entries)).unwrap();
        crate::runtime::packaged_daughters(&entries)
    };
    let manifest = packaged().manifest.to_canonical();
    let read = parse(vec![entry(&manifest, ARTIFACT)]).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].manifest_sha256, sha256(&manifest));
    assert_eq!(read[0].manifest.release_id, RELEASE);
    assert!(parse(vec![entry(&manifest, b"other uki")]).is_err());
    assert!(parse(vec![entry(&manifest, ARTIFACT), entry(&manifest, ARTIFACT)]).is_err());
    assert!(parse(vec![entry(b"{}", ARTIFACT)]).is_err());
}
