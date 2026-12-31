//! `TEE_Market.md` K3, R2, R7; GOSH Sandbox §§2-4, Interfaces §3, Extensions X3, X14: the module
//! reads the facts of a daughter order only from K3, R7, R2 and buyer order events, against
//! the packaged manifest and its admitted NetworkRelease; a foreign, unadmitted or
//! profile-mismatched order never starts provisioning.

use crate::daughter::{self, BuyerOrder, Gate};
use crate::daughter_chain::{
    facts, keep_recovered, open_leases, withhold_unfunded, Answers, Read, ORDER_ADMITTED,
    RELEASE_ADMITTED, RELEASE_RETIRING,
};
use crate::orders::DeployOrder;
use crate::PackagedManifest;
use ed25519_dalek::SigningKey;
use sandbox_records::crypto::sha256;
use sandbox_records::{
    sbc3, Artifacts, DaughterManifest, Launch, NetworkRelease, Profile, ProfileEntry, Record,
    ReferralPolicy, Source, Terms,
};
use serde_json::Value;
use std::collections::BTreeMap;
use tee_seller::avm_events::{Event, EventField};
use tee_seller::method_id;
use tee_seller::sandbox::Closed as SandboxClosed;
use tee_seller::sandbox::{self, Purchase, Rent, VerifiedOrder};

#[path = "../../../../tests/sandbox/daughter_chain_events.rs"]
pub(super) mod fx;

pub(super) const RELEASE: [u8; 32] = [0x71; 32];
pub(super) const MODULE: [u8; 32] = [0x61; 32];
pub(super) const GENERATION: u64 = 4;
const OPERATOR: [u8; 32] = super::support::OPERATOR;
pub(super) const TENANT: [u8; 32] = [0x91; 32];
const NAME: &str = "dummy";
const CODE_STORE: [u8; 64] = [0x0c; 64];
const BODY: &str = "tee.daughter_release.body";
const NOW: u64 = 1_000;
const ARTIFACT: &[u8] = b"daughter uki";
const NONCE: [u8; 32] = [9; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn release() -> NetworkRelease {
    let mut market_package_vector = [2; sbc3::VECTOR_LEN];
    // The packaged wallet code of the module's test bundle.
    market_package_vector[288..320].copy_from_slice(&super::support::wallet_package());
    NetworkRelease {
        network: [1; 32],
        market_package_vector: market_package_vector.into(),
        service_package: [3; 32],
        order_package: [4; 32],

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

pub(super) fn packaged() -> PackagedManifest {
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

/// The stable owner tuple of a test account.
fn funding(seed: u8) -> sandbox_records::LeaseFundingWallet {
    let owner = tee_market_api::Address([seed; 64]);
    let deployment_nonce = [seed; 32];
    sandbox_records::LeaseFundingWallet {
        owner: owner.0,
        deployment_nonce,
        migrate_boosts: false,
        wallet_id: tee_market_api::wallet_account::multisig_identity(
            owner,
            &deployment_nonce,
            false,
        ),
    }
}

fn terms(seller: u8) -> Terms {
    let r = release();
    Terms {
        customer_pubkey: key(1).verifying_key().to_bytes(),
        profile: profile(),
        seconds: 60,
        price_per_second: 5,
        access_key: key(2).verifying_key().to_bytes(),
        byop: false,
        seller_wallet: r.seller_wallet(&funding(seller).wallet_id).unwrap(),
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

/// The buyer order and the events of the transaction that created it.
fn created(terms: &Terms) -> (VerifiedOrder, Vec<Event>) {
    let r = release();
    let payer = funding(1);
    let init = sandbox_records::OrderInitV2 {
        funding_wallet: payer.clone(),
        order: sandbox_records::OrderInit {
            network: r.network,
            market_package_vector: r.market_package_vector,
            terms: terms.clone(),
        },
    };
    let hash = sandbox_records::crypto::blake3(&init.to_canonical());
    let owner = &terms.customer_pubkey;
    let order = sbc3::order_address(&r.order_package, owner, &NONCE, &hash);
    let deployed = fx::event(
        &order,
        "avm.account.init",
        &[
            fx::data("init_data_hash", &hash),
            fx::data("owner", owner),
            fx::data("package", &r.order_package),
            fx::data("salt", &sbc3::order_salt(&NONCE)),
            fx::data("selected_code", &r.order_selected_code_id),
        ],
        0x55,
    );
    let rent = ("rent".to_owned(), "u128", terms.rent().unwrap().to_string());
    let mut created = fx::event(
        &order,
        sandbox::ORDER_CREATED,
        &[rent.clone(), fx::data("terms_sha256", &terms.sha256())],
        0x55,
    );
    created.topics.push(hex::encode(r.order_package));
    fx::numbered(
        &mut created,
        "tee.sandbox.order_init",
        &init.to_canonical(),
        &[],
    );
    let address = payer.address(&init.order).unwrap();
    let funded = fx::event(
        &order,
        sandbox::ORDER_FUNDED,
        &[fx::address("payer", &address), rent],
        0x56,
    );
    let proof = fx::event(
        &address,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        &[
            fx::data("deployment_nonce", &payer.deployment_nonce),
            fx::num("generation", 1),
            fx::num("migrate_boosts", 0),
            fx::data("operational_key", owner),
            fx::address("owner", &payer.owner),
            fx::num("version", 1),
            fx::data("wallet_id", &payer.wallet_id),
        ],
        1,
    );
    let events = vec![deployed, created, funded, proof];
    (sandbox::verify(&events, &r).unwrap(), events)
}

/// One test chain: the K3 admission of the packaged manifest, the R7 association, the R2 order
/// of seller 3 for the buyer order of `buyer_seller`, and that buyer order's events.
pub(super) struct Chain {
    pub(super) k3: Vec<Event>,
    pub(super) orders: Vec<Event>,
    nitro: Vec<Event>,
    pub(super) leases: BTreeMap<[u8; 64], Vec<Event>>,
    pub(super) ordering_wallet: [u8; 64],
}

fn admission(manifest_sha256: [u8; 32], network_release: &NetworkRelease) -> Event {
    let fields = [
        fx::data("manifest_sha256", &manifest_sha256),
        fx::data("platform", b"snp"),
        fx::data("release_id", &RELEASE),
    ];
    let opening: Value = serde_json::from_slice(&network_release.to_canonical()).unwrap();
    let manifest: Value = serde_json::from_slice(&packaged().manifest.to_canonical()).unwrap();
    let body = serde_json::json!({
        "manifest": manifest,
        "manifest_sha256": hex::encode(manifest_sha256),
        "network_release": opening,
        "platform": "snp",
        "release_id": hex::encode(RELEASE),
    });
    let mut admitted = fx::event(&CODE_STORE, RELEASE_ADMITTED, &fields, 1);
    fx::numbered(&mut admitted, BODY, body.to_string().as_bytes(), &[]);
    admitted
}

fn association(profile: [u8; 32], name: &str) -> Event {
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
    fx::event(&c, ORDER_ADMITTED, &fields, 2)
}

pub(super) fn chain(buyer_seller: u8) -> Chain {
    let r = release();
    let c = order_contract();
    let terms = terms(buyer_seller);
    let (verified, created) = created(&terms);
    let ordering = funding(5).wallet_id;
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
    let (_, call) = sandbox::daughter_order(
        &r,
        &verified,
        &purchase,
        &key(3),
        &funding(3).wallet_id,
        1,
        &ordering,
    )
    .unwrap();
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
    let bytes = |name: &str| {
        fx::data(
            name,
            &hex::decode(call.body[name].as_str().unwrap()).unwrap(),
        )
    };
    let mut ordered = fx::event(
        &c,
        "deploy.daughter.ordered",
        &[
            fx::address("lease", &verified.order),
            fx::num("module_generation", GENERATION),
            fx::data("module_release_id", &MODULE),
            fx::num("order", 1),
            fx::num("provider", 3),
            fx::data("release_id", &RELEASE),
            bytes("service"),
            fx::data("wallet", &ordering_wallet),
        ],
        3,
    );
    fx::part(
        &mut ordered,
        "deploy.daughter.terms_v2",
        &[
            bytes("authorization"),
            bytes("hosting_profile_sha256"),
            bytes("lease_init_hash"),
            bytes("lease_nonce"),
            bytes("lease_owner"),
            fx::num("order", 1),
            bytes("tenant_sha256"),
        ],
    );
    fx::part(
        &mut ordered,
        "deploy.daughter.authority_v2",
        &[
            fx::num("order", 1),
            bytes("ordering_wallet_id"),
            fx::num("seller_generation", 1),
            fx::data("seller_operational_key", &key(3).verifying_key().to_bytes()),
            bytes("seller_wallet_id"),
        ],
    );
    Chain {
        k3: vec![admission(packaged().manifest_sha256, &r)],
        orders: vec![association(profile_sha256(), NAME), deploy_order, ordered],
        nitro: Vec::new(),
        leases: BTreeMap::from([(verified.order, created)]),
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
            nitro: &chain.nitro,
            leases: &chain.leases,
            refused: &[],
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
        matches!(f.buyer, BuyerOrder::Pending { seller_wallet, seconds: 60, .. } if seller_wallet == f.seller_wallet)
    );
    assert_eq!(gate(&chain, f), Gate::Start);
}

/// Extensions X3, X14: the module opens the texts of the nested records that K3 admits, and none
/// that K3 refuses, for a packaged release and for one out of the bundle.
#[test]
fn an_admission_opens_from_the_texts_that_k3_admits() {
    let good = chain(3);
    let content = String::from_utf8(good.k3[0].joined(BODY).unwrap()).unwrap();
    let with = |key: &str, member: &str| {
        let mut chain = chain(3);
        let key = format!(r#""{key}":{{"#);
        let text = content.replacen(&key, &format!("{key}{member}"), 1);
        assert_ne!(text, content);
        chain.k3[0].parts.clear();
        fx::numbered(&mut chain.k3[0], BODY, text.as_bytes(), &[]);
        chain
    };
    let mut other = packaged();
    other.manifest.release_id = [0x99; 32];
    for package in [&packaged(), &other] {
        let expected = read_packaged(&good, package);
        assert_eq!(expected.len(), 1);
        for (key, repeated) in [
            ("manifest", r#""platform":"snp","#.to_owned()),
            (
                "network_release",
                format!(r#""network":"{}","#, hex::encode(release().network)),
            ),
        ] {
            assert_eq!(read_packaged(&with(key, " "), package), expected);
            assert_ne!(read_packaged(&with(key, &repeated), package), expected);
        }
    }
}

/// GOSH Sandbox §2, step 3: "the funded PENDING observation ... and actual current available
/// principal/fees" come before a cloud create; "Withhold on invalid or unknown required input".
#[tokio::test]
async fn an_order_that_does_not_hold_its_rent_starts_no_attempt() {
    let chain = chain(3);
    let rent = terms(3).rent().unwrap();
    let needed = tee_seller::sandbox::held(rent).unwrap();
    let lease = *chain.leases.keys().next().unwrap();
    // Current storage debt and the funding of the two payments at the end both count.
    const HOUR: u64 = 3600;
    let storage = |due| Rent {
        last_paid: (NOW - 400) as u32,
        due,
        bytes: 100,
        frozen: false,
    };
    let (soon, late) = (100 * 400_u64, 100 * (400 + HOUR));
    let funds = |balance, due| Some((balance, storage(due)));
    for (now, funds, expected) in [
        (NOW, funds(needed + u128::from(soon), 0), Gate::Start),
        (NOW, funds(needed + u128::from(soon) - 1, 0), Gate::Pending),
        (NOW, funds(needed + u128::from(soon) + 6, 7), Gate::Pending),
        (NOW, funds(needed + u128::from(soon) + 7, 7), Gate::Start),
        (NOW + HOUR, funds(needed + u128::from(late), 0), Gate::Start),
        (
            NOW + HOUR,
            funds(needed + u128::from(late) - 1, 0),
            Gate::Pending,
        ),
        (NOW, None, Gate::Pending),
    ] {
        let mut facts = read(&chain);
        withhold_unfunded(&mut facts, now, |order| {
            assert_eq!(order, lease);
            std::future::ready(funds)
        })
        .await;
        assert_eq!(gate(&chain, &facts[0]), expected, "{funds:?}");
    }
    // S7: "never borrow another lease's principal": the rent an order lacks by one unit is not
    // found in the order beside it, which holds its own twice and stays as it was.
    let least = needed + u128::from(soon);
    let short = [0x77; 64];
    let own = read(&chain).remove(0);
    let mut lacking = own.clone();
    let BuyerOrder::Pending { order, .. } = &mut lacking.buyer else {
        panic!("a waiting order")
    };
    *order = short;
    for lacking_first in [true, false] {
        let mut pair = [own.clone(), lacking.clone()];
        if lacking_first {
            pair.reverse();
        }
        withhold_unfunded(&mut pair, NOW, |order| {
            let balance = if order == short { least - 1 } else { 2 * least };
            std::future::ready(funds(balance, 0))
        })
        .await;
        let [rich, poor] = [usize::from(lacking_first), usize::from(!lacking_first)];
        assert_eq!(pair[rich].buyer, own.buyer);
        assert_eq!(pair[poor].buyer, BuyerOrder::Unknown);
    }
    // Only a waiting order needs its money for a new create.
    let mut facts = read(&chain);
    for buyer in [BuyerOrder::Closed, BuyerOrder::Active { ends_at: NOW + 1 }] {
        facts[0].buyer = buyer.clone();
        withhold_unfunded(&mut facts, NOW, |_| std::future::ready(None)).await;
        assert_eq!(facts[0].buyer, buyer);
    }
}

#[test]
fn sandbox_regression_unpackaged_daughter_keeps_cleanup_facts() {
    let mut chain = chain(3);
    let lease = *chain.leases.keys().next().unwrap();
    let bill = SandboxClosed {
        delivered: true,
        closed_at: NOW,
        ..Default::default()
    };
    let event = fx::sandbox_closed(&lease, &bill, 9);
    chain.leases.get_mut(&lease).unwrap().push(event);
    let f = facts(
        &Read {
            code_store: &CODE_STORE,
            order_contract: &order_contract(),
            vector: &release().market_package_vector,
            k3: &chain.k3,
            orders: &chain.orders,
            nitro: &chain.nitro,
            leases: &chain.leases,
            refused: &[],
        },
        &[],
        NOW,
    );
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].order.tenant_sha256, TENANT);
    assert_eq!(f[0].buyer, BuyerOrder::Closed);
    assert!(!f[0].admitted);
}

/// Extensions X14: a release out of the bundle is reopened for cleanup only from its one admission,
/// whose records agree with its event, with each other and with the module's package vector; its own
/// K3 retirement is read with it.
#[test]
fn a_release_out_of_the_bundle_is_reopened_only_from_its_exact_admission() {
    let read = |chain: &Chain, vector: &[u8]| {
        let read = Read {
            code_store: &CODE_STORE,
            order_contract: &order_contract(),
            vector,
            k3: &chain.k3,
            orders: &chain.orders,
            nitro: &chain.nitro,
            leases: &chain.leases,
            refused: &[],
        };
        facts(&read, &[], NOW)
    };
    let vector = release().market_package_vector;
    let with = |manifest: &DaughterManifest, digest, release: &NetworkRelease| {
        let mut chain = chain(3);
        let mut admitted = admission(digest, release);
        let mut body: Value = serde_json::from_slice(&admitted.joined(BODY).unwrap()).unwrap();
        body["manifest"] = serde_json::from_slice(&manifest.to_canonical()).unwrap();
        admitted.parts.clear();
        fx::numbered(&mut admitted, BODY, body.to_string().as_bytes(), &[]);
        chain.k3 = vec![admitted];
        chain
    };
    let exact = packaged().manifest;
    let good = with(&exact, exact.sha256(), &release());
    assert!(!read(&good, &vector)[0].retired);

    let mut id = exact.clone();
    id.release_id = [0x99; 32];
    id.hosting_profiles[0].artifact_release_ids = vec![id.release_id];
    let mut binding = exact.clone();
    binding.service_binding.order_package = [0x99; 32];
    let mut other = release();
    other.order_code_hash = [0x33; 32];
    for (case, chain) in [
        ("release id", with(&id, id.sha256(), &release())),
        ("digest", with(&exact, [0x22; 32], &release())),
        ("network release", with(&exact, exact.sha256(), &other)),
        ("binding", with(&binding, binding.sha256(), &release())),
    ] {
        assert!(read(&chain, &vector).is_empty(), "{case}");
    }
    let mut twice = chain(3);
    twice.k3.push(twice.k3[0].clone());
    assert!(read(&twice, &vector).is_empty());
    let mut vector_of_another = vector.to_vec();
    vector_of_another[0] ^= 1;
    assert!(read(&good, &vector_of_another).is_empty());

    // TDD1: the retirement is effective only when the finalized checkpoint has reached it.
    for (retired, id, retire_at) in [
        (false, [0x99; 32], NOW),
        (true, RELEASE, NOW),
        (false, RELEASE, NOW + 1),
    ] {
        let chain = retiring(id, retire_at);
        assert_eq!(read(&chain, &vector)[0].retired, retired);
    }
}

/// The chain of an admitted order on which K3 retires the daughter release `id` at `retire_at`.
fn retiring(id: [u8; 32], retire_at: u64) -> Chain {
    let mut chain = chain(3);
    let fields = [fx::data("release_id", &id), fx::num("retire_at", retire_at)];
    let event = fx::event(&CODE_STORE, RELEASE_RETIRING, &fields, 4);
    chain.k3.push(event);
    chain
}

/// Market K3: modules "always enforce the effective release retirement from the code contract even
/// if the order-contract notification is delayed": no event of the order contract names it here.
#[test]
fn a_packaged_release_retired_by_the_code_contract_alone_starts_nothing() {
    for (retire_at, expected) in [(NOW, Gate::Refused), (NOW + 1, Gate::Start)] {
        let chain = retiring(RELEASE, retire_at);
        let facts = read(&chain);
        assert_eq!(facts[0].retired, expected == Gate::Refused);
        assert_eq!(gate(&chain, &facts[0]), expected);
    }
}

/// Market D5: only the events of the exact funded buyer order say that it is delivered until its
/// paid end or closed. Its history is read until it has ended or R7 completed the deletion.
#[test]
fn the_buyer_order_of_a_daughter_is_followed_to_its_end() {
    let mut chain = chain(3);
    let lease = *chain.leases.keys().next().unwrap();
    let ends_at = NOW + 60;
    let delivered = [
        fx::data("data_sha256", &[0x98; 32]),
        fx::num("ends_at", ends_at),
        ("rent".into(), "u128", "300".into()),
        (
            "seller_wallet".into(),
            "address",
            format!("{}:{}", "5a".repeat(32), "5b".repeat(32)),
        ),
        fx::num("starts_at", NOW),
    ];
    let bill = SandboxClosed {
        delivered: true,
        closed_at: NOW,
        ..Default::default()
    };
    let delivered = fx::event(&lease, sandbox::LEASE_DELIVERED, &delivered, 8);
    let closing = |source: &[u8; 64]| fx::sandbox_closed(source, &bill, 9);
    let followed =
        |chain: &Chain, now| open_leases(&order_contract(), &chain.orders, &chain.leases, now);
    let push = |chain: &mut Chain, event| {
        chain.leases.get_mut(&lease).unwrap().push(event);
    };

    // Another account closed: the order stays PENDING.
    push(&mut chain, closing(&[0x77; 64]));
    assert!(matches!(read(&chain)[0].buyer, BuyerOrder::Pending { .. }));
    push(&mut chain, delivered);
    let active = read(&chain)[0].buyer.clone();
    assert_eq!(active, BuyerOrder::Active { ends_at });
    assert!(!active.ended(ends_at - 1) && active.ended(ends_at));
    assert_eq!(followed(&chain, ends_at - 1), [lease]);
    assert!(followed(&chain, ends_at).is_empty());
    push(&mut chain, closing(&lease));
    assert_eq!(read(&chain)[0].buyer, BuyerOrder::Closed);
    assert!(followed(&chain, NOW).is_empty());
    // Without the deploy of the funded order nothing is known of it.
    chain.leases.get_mut(&lease).unwrap().remove(0);
    assert_eq!(read(&chain)[0].buyer, BuyerOrder::Unknown);

    // An order that was never read is followed until R7 completed its deletion.
    chain.leases.clear();
    assert_eq!(followed(&chain, NOW), [lease]);
    let completed = [
        fx::data("answer_sha256", &[0x98; 32]),
        fx::num("module_generation", GENERATION),
        fx::data("module_release_id", &MODULE),
        fx::num("order", 1),
        fx::num("outcome", 0),
    ];
    let completed = fx::event(&order_contract(), "deploy.delete.completed", &completed, 9);
    chain.orders.push(completed);
    assert!(followed(&chain, NOW).is_empty());
}

/// D5, V12: the module recovers the signed delivery that R7 recorded from the parts of the
/// Nitro verifier's `deploy.result`; only that answer to that order names the machine to delete.
#[test]
fn a_recorded_delivery_is_recovered_from_its_accepted_answer() {
    let (r, module) = (release(), key(0x92));
    let mut chain = chain(3);
    let delivery = |order: u64| fx::ModuleDelivery {
        release: r,
        ordering_wallet_id: funding(5).wallet_id,
        operator: OPERATOR,
        code_store: CODE_STORE,
        nitro: tee_seller::daughter_chain::verifier(&r, "nitro").unwrap(),
        order_contract: order_contract(),
        ordering: key(5),
        ordering_wallet: chain.ordering_wallet,
        module: module.clone(),
        order,
        provider: 3,
        release_id: RELEASE,
        module_release_id: MODULE,
        generation: GENERATION,
        lease: [0; 64],
        seller_wallet_id: key(3).verifying_key().to_bytes(),
        machine_id_sha256: [0x94; 32],
        hw_identity: [0x95; 32],
        nitro_epoch: 0,
        deployed_at: NOW,
    };
    let (d, other) = (delivery(1), delivery(2));
    let answer = d.tda2(0, [0; 32], [0x96; 32]);
    let accepted = |d: &fx::ModuleDelivery, answer: &[u8], at| {
        use ed25519_dalek::Signer;
        use tee_market_api::{k1, module_identity as identity};
        let mut event = d.answered(answer, at);
        let shared = k1::shared_from_init(&r.network, &r.market_package_vector).unwrap();
        let id = tee_market_api::wallet_account::multisig_identity(
            k1::multisig(&shared),
            &[0; 32],
            false,
        );
        let receipt = sha256(&identity::preimage(
            identity::ANSWER,
            &shared,
            &id,
            1,
            &sha256(answer),
        ));
        event.parts.clear();
        let signed = [answer, &d.module.sign(&receipt).to_bytes()].concat();
        fx::numbered(
            &mut event,
            "deploy.answer_v2",
            &signed,
            &[
                fx::data("module_release_id", &MODULE),
                fx::num("nitro_epoch", 0),
                fx::data("operator", &OPERATOR),
                fx::data("module_wallet_id", &id),
                fx::num("generation", 1),
            ],
        );
        event
    };
    chain.nitro = vec![
        accepted(&other, &other.tda2(0, [0; 32], [0x96; 32]), 4),
        accepted(&d, &d.tda2(0, [0; 32], [0x97; 32]), 5),
        accepted(&d, &answer, 6),
    ];
    assert_eq!(read(&chain)[0].delivery, None, "no recorded delivery");
    chain.orders.push(d.recorded(&sha256(&answer)));
    let f = read(&chain);
    assert_eq!(f[0].recorded, Some(sha256(&answer)));
    assert_eq!(f[0].delivery, Some(answer.clone()));
    chain.nitro.pop();
    assert_eq!(read(&chain)[0].delivery, None, "no accepted answer");
    // A read without the recorded answer is repeated, also when it holds a failed attempt of the
    // order and the recheck of another one.
    chain.nitro[0] = accepted(&other, &other.tda2(1, [0x79; 32], [0x96; 32]), 4);
    chain.nitro[0].event_name = "deploy.daughter.rechecked".into();
    let mut answers = Answers::from([(1, chain.nitro.clone())]);
    keep_recovered(&mut answers, &read(&chain));
    assert!(answers.is_empty());
    chain.nitro.push(accepted(&d, &answer, 6));
    answers.insert(1, chain.nitro.clone());
    keep_recovered(&mut answers, &read(&chain));
    assert_eq!(answers[&1].len(), 3);
}

/// Test builds (FR-07): a daughter order is undisposed until R7 completes its deletion,
/// and released only with both its recorded delivery and its release; events of another order,
/// another account or a miner order change nothing.
#[cfg(feature = "test-certificates")]
#[test]
fn an_undisposed_order_is_released_only_after_its_recorded_delivery() {
    let c = order_contract();
    let undisposed = |chain: &Chain| crate::daughter_chain::undisposed(&c, &chain.orders);
    let event = |source: &[u8; 64], name: &str, first: &str, order: u64| {
        let mut fields = vec![fx::data(first, &[0x98; 32]), fx::num("order", order)];
        fields.extend(match name {
            "deploy.delete.completed" => vec![
                fx::num("module_generation", GENERATION),
                fx::data("module_release_id", &MODULE),
                fx::num("outcome", 0),
            ],
            "deploy.daughter.recorded" => vec![
                fx::data("image_id_sha256", &[0x99; 32]),
                fx::data("machine_id_sha256", &[0x9a; 32]),
                fx::num("module_generation", GENERATION),
                fx::data("module_release_id", &MODULE),
                fx::data("submitting_release_id", &MODULE),
            ],
            _ => vec![],
        });
        fx::event(source, name, &fields, 9)
    };
    let recorded = |order| {
        event(
            &c,
            "deploy.daughter.recorded",
            "delivery_answer_sha256",
            order,
        )
    };
    let released = |order| event(&c, "deploy.daughter.released", "allocation", order);
    for (events, expected) in [
        (vec![], false),
        (vec![recorded(1)], false),
        // The customer cancelled before a delivery.
        (vec![released(1)], false),
        (vec![recorded(1), released(2)], false),
        (
            vec![
                recorded(1),
                event(&[0x0d; 64], "deploy.daughter.released", "allocation", 1),
            ],
            false,
        ),
        (vec![recorded(1), released(1)], true),
        (vec![released(1), recorded(1)], true),
    ] {
        let mut chain = chain(3);
        chain.orders.extend(events);
        assert_eq!(undisposed(&chain), [(1, expected)].into());
        let completed = |order| event(&c, "deploy.delete.completed", "answer_sha256", order);
        chain.orders.push(completed(2));
        assert_eq!(undisposed(&chain), [(1, expected)].into());
        chain.orders.push(completed(1));
        assert!(undisposed(&chain).is_empty());
    }
    let mut miner = chain(3);
    miner.orders = vec![miner.orders.remove(1)];
    assert!(undisposed(&miner).is_empty());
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
fn a_forged_order_or_an_unadmitted_release_yields_no_facts() {
    // A forged authorization.
    let mut forged = chain(3);
    forged.orders[2] = fx::with_field(&forged.orders[2], "authorization", &hex::encode([0x11; 64]));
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
    // X14: each string is the canonical padded base64 of its bytes: nothing missing, nothing added
    // and no other last symbol for the same bytes.
    let texts = (STANDARD.encode(&manifest), STANDARD.encode(ARTIFACT));
    let read = |manifest: &str, artifact: &str| {
        parse(vec![
            serde_json::json!({"manifest":manifest,"artifact":artifact}),
        ])
    };
    assert!(read(&texts.0, &texts.1).is_ok());
    for changed in [
        |text: &str| format!("{text}="),
        |text: &str| format!("{text}\n"),
        |text: &str| format!(" {text}"),
    ] {
        assert!(read(&changed(&texts.0), &texts.1).is_err());
        assert!(read(&texts.0, &changed(&texts.1)).is_err());
    }
    let symbols = texts.0.trim_end_matches('=');
    assert_ne!(
        symbols.len(),
        texts.0.len(),
        "the last symbol has spare bits"
    );
    let (rest, last) = symbols.split_at(symbols.len() - 1);
    let last = char::from(last.as_bytes()[0] + 1);
    let padding = &texts.0[symbols.len()..];
    assert!(read(&format!("{rest}{last}{padding}"), &texts.1).is_err());
    assert!(read(symbols, &texts.1).is_err());
}
