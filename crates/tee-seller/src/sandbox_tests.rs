//! GOSH Sandbox §§1-3, 5 and Acceptance §2 "Discovery and spam", "Placement and cleanup": the
//! seller program's discovery predicate, local slots, restart and cleanup.

use super::*;
use ed25519_dalek::SigningKey;
use sandbox_records::{Profile, ReferralPolicy};

const SELLER_WALLET: A64 = [0x51; 64];
const OTHER_WALLET: A64 = [0x52; 64];

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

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

fn terms() -> Terms {
    Terms {
        customer_pubkey: key(1),
        profile: profile(),
        minutes: 60,
        price_per_minute: 5,
        access_key: key(2),
        byop: false,
        seller_wallet: SELLER_WALLET,
        inference: None,
        referral_policy: ReferralPolicy { covered: false },
    }
}

fn init_bytes(terms: Terms) -> Vec<u8> {
    let release = release();
    OrderInit {
        network: release.network,
        market_package_vector: release.market_package_vector,
        terms,
    }
    .to_canonical()
}

/// An `AvmDeployBody` of committed code (acki-nacki bce992d7 `specs/avm-vm/avm-contracts.md`,
/// Deploy Body Binary Layout).
struct Deploy {
    selected: [u8; 32],
    package: [u8; 32],
    code_hash: [u8; 32],
    descriptor_hash: [u8; 32],
    owner: [u8; 32],
    init_hash: [u8; 32],
    ui_name: Vec<u8>,
    salt: Vec<u8>,
    init: Vec<u8>,
    code: Vec<u8>,
}

impl Deploy {
    fn new(init: Vec<u8>) -> Self {
        let release = release();
        Deploy {
            selected: release.order_selected_code_id,
            package: release.order_package,
            code_hash: release.order_code_hash,
            descriptor_hash: release.order_descriptor_hash,
            owner: key(1),
            init_hash: *blake3::hash(&init).as_bytes(),
            ui_name: Vec::new(),
            salt: sandbox_records::sbc3::order_salt(&[9; 32]).to_vec(),
            init,
            code: Vec::new(),
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut b = b"ACDP".to_vec();
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        for field in [
            &self.selected,
            &self.package,
            &self.code_hash,
            &self.descriptor_hash,
            &self.owner,
            &self.init_hash,
            &[0; 32],
            &[0; 32],
        ] {
            b.extend_from_slice(field);
        }
        b.extend_from_slice(&(self.ui_name.len() as u16).to_le_bytes());
        b.extend_from_slice(&(self.salt.len() as u16).to_le_bytes());
        b.extend_from_slice(&(self.init.len() as u32).to_le_bytes());
        b.extend_from_slice(&(self.code.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(b.len(), 288);
        b.extend_from_slice(&self.ui_name);
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.init);
        b.extend_from_slice(&self.code);
        b
    }

    fn address(&self) -> A64 {
        sandbox_records::sbc3::order_address(&self.package, &self.owner, &[9; 32], &self.init_hash)
    }
}

/// The proven `tee.sandbox.order_created` of `order` and the inbound deploy of its transaction.
fn proven(deploy: &Deploy, order: A64, terms: &Terms) -> (Event, Inbound) {
    let event = Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "aa".repeat(32),
        lt: "7".into(),
        time: 1_000,
        seq: 1,
        kind: "EXTERNAL".into(),
        event_class: crate::method_id(ORDER_CREATED).to_string(),
        event_name: ORDER_CREATED.into(),
        topics: vec![hex::encode(order), hex::encode(release().order_package)],
        // The AVM's ascending name order, as the order contract emits them.
        fields: vec![
            field("rent", "u128", &terms.rent().expect("rent").to_string()),
            field("terms_sha256", "data", &hex::encode(terms.sha256())),
        ],
    };
    let inbound = Inbound {
        hash: [0xaa; 32],
        source: None,
        destination: (
            order[..32].try_into().unwrap(),
            order[32..].try_into().unwrap(),
        ),
        signer: Some(deploy.owner),
        method_id: 0,
        deploy: true,
        body: deploy.body(),
        event_index: 0,
    };
    (event, inbound)
}

fn field(name: &str, kind: &str, value: &str) -> EventField {
    EventField {
        name: name.into(),
        kind: kind.into(),
        value: Some(value.into()),
    }
}

fn valid() -> (Deploy, A64, Event, Inbound) {
    let deploy = Deploy::new(init_bytes(terms()));
    let order = deploy.address();
    let (event, inbound) = proven(&deploy, order, &terms());
    (deploy, order, event, inbound)
}

fn row(event: &Event) -> Value {
    serde_json::json!({
        "chain_order": "1", "block_id": event.block_id, "src_dapp_id": event.src_dapp_id,
        "src_account": event.src_account, "tx_hash": event.tx_hash, "lt": event.lt,
        "time": event.time, "seq": event.seq, "kind": event.kind,
        "event_class": event.event_class, "event_name": event.event_name,
        "topics": event.topics,
        "fields": event.fields.iter().map(|f| serde_json::json!(
            {"name": f.name, "type": f.kind, "value": f.value})).collect::<Vec<_>>(),
    })
}

#[test]
fn an_authentic_funded_order_is_verified() {
    let (_, order, event, inbound) = valid();
    let hint = hint(&row(&event), &release()).expect("hint");
    assert_eq!(hint.order, order);
    let verified = verify(&event, &inbound, &release()).expect("verified");
    assert_eq!(verified.order, order);
    assert_eq!(verified.terms, terms());
    assert_eq!(verified.rent, 300);
    assert_eq!(verified.nonce, [9; 32]);
    assert_eq!(
        verified.init_hash,
        *blake3::hash(&init_bytes(terms())).as_bytes()
    );
}

/// Acceptance §2: a contract emitting the identical class, name, topics and fields from another
/// address, a topic address unequal to the source and wrong syntax are refused by the cheap checks.
#[test]
fn forged_rows_are_refused_before_any_proof() {
    let (_, _, event, _) = valid();
    let base = row(&event);
    let mut forged = base.clone();
    forged["src_dapp_id"] = Value::from("cc".repeat(32));
    forged["src_account"] = Value::from("cc".repeat(32));
    assert_eq!(hint(&forged, &release()), Err(Skip::Source));
    let mut other_dapp = base.clone();
    other_dapp["src_dapp_id"] = Value::from("dd".repeat(32));
    assert_eq!(hint(&other_dapp, &release()), Err(Skip::Source));
    for (key, value) in [
        ("event_name", Value::from("tee.sandbox.order.create")),
        ("event_class", Value::from("1")),
        ("kind", Value::from("INTERNAL")),
    ] {
        let mut changed = base.clone();
        changed[key] = value;
        assert_eq!(hint(&changed, &release()), Err(Skip::Syntax), "{key}");
    }
    let mut wrong_package = base.clone();
    wrong_package["topics"][1] = Value::from("ee".repeat(32));
    assert_eq!(hint(&wrong_package, &release()), Err(Skip::Source));
    let mut three_topics = base.clone();
    three_topics["topics"]
        .as_array_mut()
        .unwrap()
        .push(Value::from("00"));
    assert_eq!(hint(&three_topics, &release()), Err(Skip::Syntax));
    let mut extra_field = base.clone();
    extra_field["fields"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"name": "x", "type": "u64", "value": "1"}));
    assert_eq!(hint(&extra_field, &release()), Err(Skip::Syntax));
    let mut bad_rent = base.clone();
    bad_rent["fields"][0]["value"] = Value::from("01");
    assert_eq!(hint(&bad_rent, &release()), Err(Skip::Syntax));
    // The terms field under another name or kind, or not 32 bytes of lowercase hex.
    for (key, value) in [
        ("name", Value::from("terms")),
        ("type", Value::from("u64")),
        ("value", Value::from("00".repeat(31))),
        ("value", Value::from("AA".repeat(32))),
    ] {
        let mut changed = base.clone();
        changed["fields"][1][key] = value;
        assert_eq!(hint(&changed, &release()), Err(Skip::Syntax), "{key}");
    }
    // The fields in an order the AVM cannot emit (it sorts them by name).
    let mut unsorted = base.clone();
    unsorted["fields"].as_array_mut().unwrap().swap(0, 1);
    assert_eq!(hint(&unsorted, &release()), Err(Skip::Syntax));
    // Source ids that are not 32 bytes of hex.
    for key in ["src_dapp_id", "src_account"] {
        let mut changed = base.clone();
        changed[key] = Value::from("zz".repeat(32));
        assert_eq!(hint(&changed, &release()), Err(Skip::Syntax), "{key}");
    }
}

/// Acceptance §2: the deploy, its identity and the committed init decide, not a label.
#[test]
fn a_wrong_deploy_or_init_is_refused() {
    let release = release();
    type Change = Box<dyn Fn(&mut Deploy)>;
    let cases: Vec<(&str, Change)> = vec![
        ("selection", Box::new(|d| d.selected = [0x15; 32])),
        ("package", Box::new(|d| d.package = [0x14; 32])),
        ("code", Box::new(|d| d.code_hash = [0x16; 32])),
        ("descriptor", Box::new(|d| d.descriptor_hash = [0x17; 32])),
        ("new code", Box::new(|d| d.code = vec![0; 8])),
        ("ui name", Box::new(|d| d.ui_name = b"x".to_vec())),
        ("salt", Box::new(|d| d.salt = b"sandbox.ordeR".to_vec())),
        ("init hash", Box::new(|d| d.init_hash = [0x18; 32])),
    ];
    for (what, change) in cases {
        let mut deploy = Deploy::new(init_bytes(terms()));
        change(&mut deploy);
        let order = deploy.address();
        let (event, inbound) = proven(&deploy, order, &terms());
        assert_eq!(
            verify(&event, &inbound, &release),
            Err(Skip::Deploy),
            "{what}"
        );
    }
    // A signer other than the deploy owner, a non-deploy message, an internal message.
    let (_, _, event, inbound) = valid();
    let mut signer = inbound.clone();
    signer.signer = Some(key(7));
    assert_eq!(verify(&event, &signer, &release), Err(Skip::Deploy));
    let mut call = inbound.clone();
    call.deploy = false;
    assert_eq!(verify(&event, &call, &release), Err(Skip::Deploy));
    let mut internal = inbound.clone();
    internal.source = Some(([1; 32], [1; 32]));
    assert_eq!(verify(&event, &internal, &release), Err(Skip::Deploy));
    // An external deploy without a signer, or to another account than the event's source.
    let mut unsigned = inbound.clone();
    unsigned.signer = None;
    assert_eq!(verify(&event, &unsigned, &release), Err(Skip::Deploy));
    let mut elsewhere = inbound.clone();
    elsewhere.destination = ([0x31; 32], [0x31; 32]);
    assert_eq!(verify(&event, &elsewhere, &release), Err(Skip::Deploy));
    // The `sandbox.order` salt with a nonce of other than 32 bytes.
    for nonce in [31usize, 33] {
        let mut deploy = Deploy::new(init_bytes(terms()));
        deploy.salt = [ORDER_SALT_PREFIX, &vec![9; nonce][..]].concat();
        let (event, inbound) = proven(&deploy, deploy.address(), &terms());
        assert_eq!(
            verify(&event, &inbound, &release),
            Err(Skip::Deploy),
            "{nonce}"
        );
    }
    // A malformed deploy body: another magic, a body longer or shorter than its sections.
    let (_, _, event, inbound) = valid();
    let mut bodies = vec![inbound.body.clone(); 3];
    bodies[0][..4].copy_from_slice(b"ACDQ");
    bodies[1].push(0);
    bodies[2].pop();
    for body in bodies {
        let mut changed = inbound.clone();
        changed.body = body;
        assert_eq!(verify(&event, &changed, &release), Err(Skip::Deploy));
    }
}

#[test]
fn a_wrong_network_terms_or_economics_is_refused() {
    let release = release();
    // Wrong network or vector in OrderInit.
    for change in [0usize, 1] {
        let mut init = OrderInit {
            network: release.network,
            market_package_vector: release.market_package_vector,
            terms: terms(),
        };
        if change == 0 {
            init.network = [0x21; 32];
        } else {
            init.market_package_vector = [0x22; sandbox_records::sbc3::VECTOR_LEN];
        }
        let deploy = Deploy::new(init.to_canonical());
        let order = deploy.address();
        let (event, inbound) = proven(&deploy, order, &terms());
        assert_eq!(verify(&event, &inbound, &release), Err(Skip::Terms));
    }
    // Terms of another customer than the deploy owner.
    let mut other = terms();
    other.customer_pubkey = key(3);
    let deploy = Deploy::new(init_bytes(other.clone()));
    let order = deploy.address();
    let (event, inbound) = proven(&deploy, order, &other);
    assert_eq!(verify(&event, &inbound, &release), Err(Skip::Terms));
    // Event fields that differ from the committed init.
    let (_, order, mut event, inbound) = valid();
    event.fields[0] = field("rent", "u128", "301");
    assert_eq!(verify(&event, &inbound, &release), Err(Skip::Terms));
    let (_, _, mut event, _) = valid();
    event.fields[1] = field("terms_sha256", "data", &"00".repeat(32));
    let (_, _, _, inbound) = valid();
    assert_eq!(verify(&event, &inbound, &release), Err(Skip::Terms));
    // Native inference with a covered referral (Interfaces §2 Terms) is an order like any other
    // (GOSH Sandbox §5): the seller generates nothing for it before the funded order.
    let mut inference = terms();
    inference.inference = Some(sandbox_records::TermsInference {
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
    inference.referral_policy = ReferralPolicy { covered: true };
    let deploy = Deploy::new(init_bytes(inference.clone()));
    let order_inference = deploy.address();
    let (event, inbound) = proven(&deploy, order_inference, &inference);
    let verified = verify(&event, &inbound, &release).unwrap();
    assert_eq!(verified.order, order_inference);
    assert_eq!(verified.terms, inference);
    // A noncanonical init is not an order.
    let mut init = init_bytes(terms());
    init.insert(1, b' ');
    let deploy = Deploy::new(init);
    let (event, inbound) = proven(&deploy, deploy.address(), &terms());
    assert_eq!(verify(&event, &inbound, &release), Err(Skip::Terms));
    let _ = order;
}

/// The topic address must be the recomputed originator address.
#[test]
fn an_address_other_than_the_derived_one_is_refused() {
    let deploy = Deploy::new(init_bytes(terms()));
    let (event, inbound) = proven(&deploy, [0x33; 64], &terms());
    assert_eq!(verify(&event, &inbound, &release()), Err(Skip::Deploy));
}

fn configure(slots: u64) -> SandboxConfigure {
    SandboxConfigure {
        enabled: true,
        profile: profile(),
        min_price_per_minute: 5,
        slots,
    }
}

fn order(seed: u8, terms: Terms) -> VerifiedOrder {
    VerifiedOrder {
        order: [seed; 64],
        rent: terms.rent().unwrap(),
        terms_sha256: terms.sha256(),
        terms,
        nonce: [9; 32],
        init_hash: [0x19; 32],
    }
}

/// GOSH Sandbox §1: one slot per verified order address, counted until actual cleanup;
/// configured price, profile and capacity apply; disabled starts nothing new.
#[cfg(not(feature = "test-certificates"))]
#[test]
fn slots_count_until_cleanup() {
    let mut slots = Slots::default();
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Config));
    slots.configure(configure(2));
    assert_eq!(slots.consider(&order(1, terms())), Ok(()));
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Duplicate));
    let mut cheap = terms();
    cheap.price_per_minute = 4;
    assert_eq!(slots.consider(&order(2, cheap)), Err(Skip::Config));
    let mut big = terms();
    big.profile.vcpu = 4;
    assert_eq!(slots.consider(&order(2, big)), Err(Skip::Config));
    assert_eq!(slots.consider(&order(2, terms())), Ok(()));
    assert_eq!(slots.consider(&order(3, terms())), Err(Skip::Capacity));
    assert_eq!(slots.used(), 2);
    // Order 1 closes: its rental goes to cleanup and still holds its slot.
    assert_eq!(slots.closed(&[1; 64]), Some(Stop::Cleanup));
    assert_eq!(slots.consider(&order(3, terms())), Err(Skip::Capacity));
    slots.cleaned(&[1; 64]);
    assert_eq!(slots.used(), 1);
    assert_eq!(slots.consider(&order(3, terms())), Ok(()));
    // A repeated or old event of a finished order never starts a second rental.
    slots.cleaned(&[3; 64]);
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Duplicate));
    assert_eq!(slots.consider(&order(3, terms())), Err(Skip::Duplicate));
    // Disable stops new slots; existing ones continue.
    let mut off = configure(5);
    off.enabled = false;
    slots.configure(off);
    assert_eq!(slots.consider(&order(4, terms())), Err(Skip::Config));
    assert_eq!(slots.used(), 1);
}

/// Test builds: a rental takes a slot of the limit only while it is provisioned; every other
/// rule of `slots_count_until_cleanup` holds.
#[cfg(feature = "test-certificates")]
#[test]
fn slots_of_a_test_build_count_until_delivery() {
    let mut slots = Slots::default();
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Config));
    slots.configure(configure(1));
    assert_eq!(slots.consider(&order(1, terms())), Ok(()));
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Duplicate));
    let mut cheap = terms();
    cheap.price_per_minute = 4;
    assert_eq!(slots.consider(&order(2, cheap)), Err(Skip::Config));
    let mut big = terms();
    big.profile.vcpu = 4;
    assert_eq!(slots.consider(&order(2, big)), Err(Skip::Config));
    assert_eq!(slots.consider(&order(2, terms())), Err(Skip::Capacity));
    slots.delivered(&[1; 64]);
    assert_eq!(slots.consider(&order(2, terms())), Ok(()));
    // Order 2 closes undelivered: its cleanup holds nothing of the limit.
    assert_eq!(slots.closed(&[2; 64]), Some(Stop::Cleanup));
    assert_eq!(slots.used(), 2);
    assert_eq!(slots.consider(&order(3, terms())), Ok(()));
    assert!(slots.still_admitted(&order(3, terms())));
    assert_eq!(slots.consider(&order(4, terms())), Err(Skip::Capacity));
    slots.cleaned(&[2; 64]);
    assert_eq!(slots.used(), 2);
    assert_eq!(slots.consider(&order(2, terms())), Err(Skip::Duplicate));
    let mut off = configure(5);
    off.enabled = false;
    slots.configure(off);
    assert_eq!(slots.consider(&order(4, terms())), Err(Skip::Config));
}

/// GOSH Sandbox §§3, 5: the delivery keeps the slot active until close; a close stops.
#[test]
fn terminal_events_stop_slots() {
    let mut slots = Slots::default();
    slots.configure(configure(3));
    for seed in 1..=3 {
        slots.consider(&order(seed, terms())).unwrap();
    }
    slots.delivered(&[1; 64]);
    assert_eq!(slots.stage(&[1; 64]), Some(Stage::Active));
    assert_eq!(slots.closed(&[1; 64]), Some(Stop::Cleanup));
    assert_eq!(slots.closed(&[2; 64]), Some(Stop::Cleanup));
    assert_eq!(slots.stage(&[2; 64]), Some(Stage::Cleanup));
    // A terminal event of an order without a rental bars a later rental.
    assert_eq!(slots.closed(&[7; 64]), None);
    assert_eq!(slots.used(), 3);
    slots.configure(configure(9));
    assert_eq!(slots.consider(&order(7, terms())), Err(Skip::Duplicate));
    // Recheck before spending: only a still pending rental may spend.
    assert!(!slots.may_spend(&[1; 64]));
    assert!(!slots.may_spend(&[2; 64]));
    assert!(slots.may_spend(&[3; 64]));
    assert!(!slots.may_spend(&[8; 64]));
}

/// GOSH Sandbox §1: restart reconstructs the live slots from verified chain and hosting
/// state; each holds a slot even above the configured limit, so no duplicate starts.
#[test]
fn restart_reconstructs_slots() {
    let mut slots = Slots::default();
    slots.configure(configure(1));
    slots.restore([1; 64], Stage::Provisioning);
    slots.restore([2; 64], Stage::Cleanup);
    assert_eq!(slots.used(), 2);
    assert_eq!(slots.consider(&order(1, terms())), Err(Skip::Duplicate));
    assert_eq!(slots.consider(&order(3, terms())), Err(Skip::Capacity));
    slots.cleaned(&[2; 64]);
    slots.cleaned(&[1; 64]);
    assert_eq!(slots.consider(&order(3, terms())), Ok(()));
}

/// P19 and GOSH Sandbox §3: retry only after a proven refusal and only while pending; an
/// unknown outcome never repeats a paid call.
#[test]
fn retries_only_on_proven_refusal() {
    let mut slots = Slots::default();
    slots.configure(configure(2));
    slots.consider(&order(1, terms())).unwrap();
    slots.consider(&order(2, terms())).unwrap();
    assert!(slots.may_retry(&[1; 64], Outcome::Refused));
    assert!(!slots.may_retry(&[1; 64], Outcome::Unknown));
    assert!(!slots.may_retry(&[1; 64], Outcome::Accepted));
    slots.delivered(&[2; 64]);
    assert!(!slots.may_retry(&[2; 64], Outcome::Refused));
    assert!(!slots.may_retry(&[9; 64], Outcome::Refused));
}

fn order_event(order: &A64, name: &str, fields: Vec<EventField>) -> Event {
    Event {
        block_id: "00".repeat(32),
        src_dapp_id: hex::encode(&order[..32]),
        src_account: hex::encode(&order[32..]),
        tx_hash: "bb".repeat(32),
        lt: "8".into(),
        time: 2_000,
        seq: 0,
        kind: "EXTERNAL".into(),
        // The order contract's class of these events, `common::EVENT_CLASS`.
        event_class: "1300".into(),
        event_name: name.into(),
        topics: vec![hex::encode(order)],
        fields,
    }
}

/// GOSH Sandbox §5: `lease_delivered{seller_wallet,data_sha256,starts_at,ends_at,rent}` and
/// `lease_closed` of the exact order, with the ordinary full source address topic.
#[test]
fn order_events_name_their_seller_and_close() {
    let order = [0x44; 64];
    let seller = format!("{}:{}", "51".repeat(32), "51".repeat(32));
    let fields = vec![
        field("data_sha256", "data", &"0d".repeat(32)),
        field("ends_at", "u64", "3700"),
        field("rent", "u128", "300"),
        field("seller_wallet", "address", &seller),
        field("starts_at", "u64", "100"),
    ];
    let delivered = order_event(&order, LEASE_DELIVERED, fields.clone());
    assert_eq!(
        lease_delivered(&delivered, &order),
        Some(Delivered {
            seller_wallet: SELLER_WALLET,
            digest: [0x0d; 32],
            starts_at: 100,
            ends_at: 3700,
            rent: 300,
        })
    );
    assert_eq!(lease_delivered(&delivered, &[0x45; 64]), None);
    let mut wrong_topic = delivered.clone();
    wrong_topic.topics = vec![hex::encode([0x45; 64])];
    assert_eq!(lease_delivered(&wrong_topic, &order), None);
    // §5 fixes no class for these events: another class is read the same.
    let mut other_class = delivered.clone();
    other_class.event_class = crate::method_id(LEASE_DELIVERED).to_string();
    assert!(lease_delivered(&other_class, &order).is_some());
    // The AVM emits the fields only in ascending name order; another order is not its event.
    let mut unsorted = delivered.clone();
    unsorted.fields.swap(0, 3);
    assert_eq!(lease_delivered(&unsorted, &order), None);
    let mut kind = delivered.clone();
    kind.fields[1] = field("ends_at", "u128", "3700");
    assert_eq!(lease_delivered(&kind, &order), None);
    let mut missing = delivered.clone();
    missing.fields.pop();
    assert_eq!(lease_delivered(&missing, &order), None);
    let closed = order_event(
        &order,
        LEASE_CLOSED,
        vec![
            field("closed_at", "u64", "200"),
            field("delivered", "u64", "1"),
            field("refund", "u128", "0"),
        ],
    );
    assert_eq!(
        lease_closed(&closed, &order),
        Some(Closed {
            delivered: true,
            closed_at: 200,
            refund: 0,
        })
    );
    assert_eq!(lease_closed(&delivered, &order), None);
    assert_eq!(lease_closed(&closed, &[0x45; 64]), None);
    // Security Protocol S7: `delivered` is U64 0/1, never the AVM bool or another number.
    for (kind, value) in [("bool", "true"), ("u64", "2")] {
        let mut other = closed.clone();
        other.fields[1] = field("delivered", kind, value);
        assert_eq!(lease_closed(&other, &order), None);
    }
}

/// The rows the order contract emits (`contracts/sandbox-order` test
/// `emitted_order_events_are_the_client_fixture` keeps `tests/sandbox/order_events.json` equal to
/// its real output) are read by the seller's and the customer client's parsers.
#[test]
fn contract_emitted_order_events_are_parsed() {
    use serde_json::json;
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("../../../tests/sandbox/order_events.json")).unwrap();
    // The row fields that locate an event in its block, which the contract does not set.
    let row = |i: usize| -> Value {
        let mut row = rows[i].clone();
        row["block_id"] = json!("00".repeat(32));
        row["tx_hash"] = json!("aa".repeat(32));
        row["lt"] = json!("1");
        row["time"] = json!(1);
        row["seq"] = json!(1);
        row
    };
    let event = |i: usize| -> Event { serde_json::from_value(row(i)).unwrap() };
    let created = event(0);
    let order: A64 = hex::decode(&created.topics[0]).unwrap().try_into().unwrap();
    let mut release = release();
    release.order_package = hex::decode(&created.topics[1]).unwrap().try_into().unwrap();
    let created_hint = hint(&row(0), &release).unwrap();
    assert_eq!((created_hint.order, created_hint.rent), (order, 300));
    let delivered = lease_delivered(&event(1), &order).unwrap();
    assert_eq!(
        (delivered.rent, delivered.ends_at - delivered.starts_at),
        (300, 3_600)
    );
    let cancelled = lease_closed(&event(2), &order).unwrap();
    assert_eq!((cancelled.delivered, cancelled.refund), (false, 90_299));
    let ended = lease_closed(&event(3), &order).unwrap();
    assert_eq!((ended.delivered, ended.refund), (true, 90_299));
    assert_eq!(
        release_requested(&event(4), &order),
        Some(SandboxReleaseDaughter {
            operator: [0x66; 32],
            order: 7
        })
    );
}

use sandbox_records::canon::Origin;
use sandbox_records::sbc3::{self, Certificate, Preimage};
use sandbox_records::{Artifacts, Delivery, SandboxReleaseDaughter, Session};

const SELLER_KEY_SEED: u8 = 0x61;

/// GOSH Sandbox §4: the seller's own service at ServiceInit's K1 address.
fn service_of(release: &NetworkRelease, seller: &[u8; 32]) -> A64 {
    sbc3::ServiceInit {
        network: release.network,
        vector: release.market_package_vector,
        seller_key: *seller,
        order_package: release.order_package,
        sponsor: release.sponsor,
    }
    .address(&release.service_package)
    .unwrap()
}

fn verified() -> VerifiedOrder {
    order(0x44, terms())
}

fn delivery() -> Delivery {
    let release = release();
    let order = verified();
    Delivery {
        manifest: Session {
            network: release.network,
            lease: order.order,
            terms_sha256: order.terms_sha256,
            seller_wallet: SELLER_WALLET,
            parent_identity_sha256: [5; 32],
            daughter_release: [6; 32],
            boot_sha256: [7; 32],
            assignment_sha256: [8; 32],
            profile: profile(),
            observed_resources: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [9; 32],
                runsc_sha256: [10; 32],
                enforcement_sha256: [11; 32],
            },
            accounting_pubkey: key(3),
            tls_spki_sha256: [13; 32],
            endpoint: Origin::parse("https://203.0.113.7:8700").unwrap(),
            inference: None,
        },
        attestation_challenge: [14; 32],
        evidence_sha256: [15; 32],
    }
}

/// W1: `send` = len || to || method id || value flag || (SHELL id || value if flagged) || fuel
/// || len(len(fields) || fields).
fn fields_of(call: &WalletCall) -> (u64, Vec<u8>) {
    let body = call.send_body(7).unwrap();
    let inner = &body[4..];
    assert_eq!(&inner[..64], &call.to);
    let method = u64::from_le_bytes(inner[64..72].try_into().unwrap());
    let value = if call.value > 0 {
        assert_eq!(&inner[72..76], &1u32.to_le_bytes());
        assert_eq!(&inner[76..80], &2u32.to_le_bytes());
        assert_eq!(&inner[80..96], &call.value.to_le_bytes());
        20
    } else {
        assert_eq!(&inner[72..76], &0u32.to_le_bytes());
        0
    };
    let rest = &inner[76 + value + 16..];
    let outer = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    let len = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
    assert_eq!(outer, len + 4);
    (method, rest[8..8 + len].to_vec())
}

/// GOSH Sandbox §4, M C9.2-C9.3: the W4 `stream.invoice` carries zero registration bytes for W4
/// to stamp, `n` zero, the 187-byte SBC3 and for kind 1 the u32le-prefixed Delivery opening.
#[test]
fn the_delivery_invoice_is_the_w4_carrier_with_its_trailer() {
    let certificate = [0xc3; 187];
    let opening = delivery().to_canonical();
    let call = invoice_call(&[0x44; 64], &certificate, &opening);
    assert_eq!(call.to, [0x44; 64]);
    assert_eq!(call.value, 0);
    let (method, fields) = fields_of(&call);
    assert_eq!(method, crate::method_id("stream.invoice"));
    let mut expected = vec![0; 113 + 8];
    expected.extend_from_slice(&certificate);
    expected.extend_from_slice(&(opening.len() as u32).to_le_bytes());
    expected.extend_from_slice(&opening);
    assert_eq!(fields, expected);
}

/// GOSH Sandbox §5 and Interfaces §2: `sandbox.configure` and `sandbox.release_daughter` carry
/// the exact canonical bodies.
#[test]
fn configure_and_release_carry_their_canonical_bodies() {
    let config = configure(3);
    let release = release();
    let seller = key(SELLER_KEY_SEED);
    let call = configure_call(&release, &seller, &config).unwrap();
    assert_eq!(call.to, service_of(&release, &seller));
    let (method, fields) = fields_of(&call);
    assert_eq!(method, crate::method_id("sandbox.configure"));
    assert_eq!(fields, config.to_canonical());
    let release_daughter = SandboxReleaseDaughter {
        operator: [0x72; 32],
        order: 1 << 60,
    };
    let rent = |due| Rent {
        last_paid: 1_000,
        due,
        ..Rent::default()
    };
    let funding = StorageFunding {
        attachment: 700_000_007,
        interval_s: 500_000,
    };
    let storage = |unpaid_s: u64| rent(0).reserve(1_000 + unpaid_s, &funding).unwrap();
    for (unpaid_s, attachments) in [(0, 1), (499_999, 1), (500_000, 2), (500_001, 2)] {
        assert_eq!(storage(unpaid_s), attachments * 700_000_007, "{unpaid_s}");
        assert_eq!(
            rent(7).reserve(1_000 + unpaid_s, &funding),
            Some(storage(unpaid_s) + 7)
        );
    }
    assert_eq!(rent(0).reserve(999, &funding), Some(700_000_007));
    assert_eq!(rent(u128::MAX).reserve(1_000, &funding), None);
    assert!(rent(0).reserve(u64::MAX, &funding).is_some());
    assert_eq!(Rent::default().reserve(1_000, &funding), None);
    let call = release_call(&[0x44; 64], &release_daughter, storage(60));
    assert_eq!(call.to, [0x44; 64]);
    // The closed order holds no SHELL for its rent: one attachment for each started interval,
    // and its earlier debt.
    assert_eq!(call.value, 10_002 + 700_000_007);
    let late = release_call(&[0x44; 64], &release_daughter, storage(1_250_000));
    assert_eq!(late.value, 10_002 + 3 * 700_000_007);
    let (method, fields) = fields_of(&call);
    assert_eq!(method, crate::method_id("sandbox.release_daughter"));
    assert_eq!(fields, release_daughter.to_canonical());
    assert_eq!(
        String::from_utf8(fields).unwrap(),
        format!(
            "{{\"operator\":\"{}\",\"order\":\"1152921504606846976\"}}",
            "72".repeat(32)
        )
    );
}

/// Interfaces §4.1: the exact LEASE_DELIVERED request, and the returned certificate is accepted
/// only for this order, seller, Delivery digest and kind.
#[test]
fn the_delivery_signature_request_and_certificate_are_exact() {
    let release = release();
    let delivery = delivery();
    // Security Protocol S4: data = {decision,order_init,lease_nonce,delivery,evidence}.
    let manifest = delivery.manifest.clone();
    fn opening<T>(record: T) -> sandbox_records::AttestationOpening<T> {
        sandbox_records::AttestationOpening {
            record,
            challenge: [1; 32],
            evidence: vec![1],
            collateral: vec![vec![2]],
        }
    }
    let data = sandbox_records::LeaseDelivered {
        decision: sandbox_records::Decision {
            block_id: [3; 32],
            order_init_hash: verified().init_hash,
            terms_sha256: verified().terms_sha256,
            checkpoint_time: 7,
            authority_until: 9,
            registration: [4; sbc3::REGISTRATION_LEN],
        },
        order_init: OrderInit {
            network: release.network,
            market_package_vector: release.market_package_vector,
            terms: terms(),
        },
        lease_nonce: verified().nonce,
        delivery: delivery.clone(),
        evidence: sandbox_records::DeliveryEvidence {
            boot: opening(sandbox_records::Boot {
                network: release.network,
                placement: sandbox_records::Placement::Vlek {
                    hosting_profile_sha256: [0x9d; 32],
                    csp_id: vec![1],
                    allocation_id: b"a".to_vec(),
                },
                daughter_release: [6; 32],
                profile: manifest.profile,
                tls_spki_sha256: [7; 32],
                endpoint: manifest.endpoint,
                key: sandbox_records::BootKey::AssignmentPubkey(key(8)),
            }),
            boot_view: sandbox_records::AppraisalView {
                decision_block: [1; 32],
                policies: Vec::new(),
                admissions: Vec::new(),
            },
            session_view: sandbox_records::AppraisalView {
                decision_block: [1; 32],
                policies: Vec::new(),
                admissions: Vec::new(),
            },
            assignment: sandbox_records::Assignment {
                network: release.network,
                allocation: [9; 32],
                boot_sha256: manifest.boot_sha256,
                lease: manifest.lease,
                terms_sha256: manifest.terms_sha256,
                challenge: [10; 32],
                seller_wallet: SELLER_WALLET,
                parent_addresses: Vec::new(),
            },
            parent_signature: [11; 64],
            assignment_signature: [12; 64],
            session: opening(manifest),
            buyer_wallet_init: None,
            module: None,
        },
    };
    let request = sign_delivered_request(&[0x44; 64], &data);
    let expected = format!(
        "{{\"data\":{},\"destination\":\"{}\",\"kind\":\"LEASE_DELIVERED\",\"subject\":\"0\"}}",
        String::from_utf8(data.to_canonical()).unwrap(),
        "44".repeat(64)
    );
    assert!(expected.starts_with("{\"data\":{\"decision\":{\"authority_until\":\"9\""));
    assert_eq!(String::from_utf8(request).unwrap(), expected);
    let seller = SigningKey::from_bytes(&[SELLER_KEY_SEED; 32])
        .verifying_key()
        .to_bytes();
    let good = Certificate {
        preimage: Preimage {
            kind: sbc3::LEASE_DELIVERED,
            scope: sbc3::scope(&release.network, &[0x44; 64], &SELLER_WALLET),
            issued_at: 5,
            digest: delivery.sha256(),
            aux: seller,
        },
        signature: [0x5a; 64],
    };
    let expect = Expected {
        network: release.network,
        order: [0x44; 64],
        seller_wallet: SELLER_WALLET,
        seller_pubkey: seller,
        digest: delivery.sha256(),
    };
    let answer = |cert: &Certificate| {
        format!("{{\"certificate\":\"{}\"}}", hex::encode(cert.to_bytes())).into_bytes()
    };
    assert_eq!(
        signed_certificate(&answer(&good), &expect),
        Some(good.to_bytes())
    );
    let mut changes: Vec<Certificate> = Vec::new();
    for n in 0..4 {
        let mut c = good;
        match n {
            0 => c.preimage.kind = sbc3::ACCOUNT_FINAL,
            1 => c.preimage.scope = [0; 32],
            2 => c.preimage.digest = [0; 32],
            _ => c.preimage.aux = [0; 32],
        }
        changes.push(c);
    }
    for c in &changes {
        assert_eq!(signed_certificate(&answer(c), &expect), None);
    }
    let extra = format!(
        "{{\"certificate\":\"{}\",\"x\":\"0\"}}",
        hex::encode(good.to_bytes())
    );
    assert_eq!(signed_certificate(extra.as_bytes(), &expect), None);
}

/// Interfaces §4.1: the exact ASSIGNMENT request and its `{signature}` response.
#[test]
fn the_assignment_signature_request_is_exact() {
    let data = AssignmentData {
        allocation: [1; 32],
        boot_sha256: [2; 32],
        terms_sha256: [3; 32],
        challenge: [4; 32],
        parent_addresses: vec!["198.51.100.7".into(), "2001:db8::7".into()],
        assignment_pubkey: key(5),
        assignment_signature: [6; 64],
    };
    let request = sign_assignment_request(&[0x44; 64], &data);
    let expected = format!(
        "{{\"data\":{{\"allocation\":\"{}\",\"assignment_pubkey\":\"{}\",\"assignment_signature\":\"{}\",\"boot_sha256\":\"{}\",\"challenge\":\"{}\",\"parent_addresses\":[\"198.51.100.7\",\"2001:db8::7\"],\"terms_sha256\":\"{}\"}},\"destination\":\"{}\",\"kind\":\"ASSIGNMENT\",\"subject\":\"0\"}}",
        "01".repeat(32),
        hex::encode(key(5)),
        "06".repeat(64),
        "02".repeat(32),
        "04".repeat(32),
        "03".repeat(32),
        "44".repeat(64)
    );
    assert_eq!(String::from_utf8(request).unwrap(), expected);
    let answer = format!("{{\"signature\":\"{}\"}}", "07".repeat(64));
    assert_eq!(signed_assignment(answer.as_bytes()), Some([7; 64]));
    assert_eq!(signed_assignment(b"{\"signature\":\"07\"}"), None);
}

/// GOSH Sandbox §§3-4: delivery is signed only for the exact order, Terms, seller, network,
/// requested profile with sufficient observed resources and no unrequested feature.
#[test]
fn a_delivery_for_other_terms_is_not_signed() {
    let release = release();
    let order = verified();
    assert_eq!(
        check_delivery(&delivery(), &order, &release, &SELLER_WALLET),
        Ok(())
    );
    let mut cases: Vec<Delivery> = Vec::new();
    for n in 0..7 {
        let mut d = delivery();
        let m = &mut d.manifest;
        match n {
            0 => m.network = [0x21; 32],
            1 => m.lease = [0x45; 64],
            2 => m.terms_sha256 = [0; 32],
            3 => m.seller_wallet = OTHER_WALLET,
            4 => m.profile.vcpu = 4,
            5 => m.observed_resources.ram_mib = 1,
            // Interfaces §2 Session: inference members only for an order with inference.
            _ => {
                m.inference = Some(sandbox_records::SessionInference {
                    buyer_wallet_pubkey: [1; 32],
                    recovery_capsule_sha256: [2; 32],
                    inference_policy_sha256: [3; 32],
                })
            }
        }
        cases.push(d);
    }
    for (n, d) in cases.iter().enumerate() {
        assert_eq!(
            check_delivery(d, &order, &release, &SELLER_WALLET),
            Err(Skip::Terms),
            "{n}"
        );
    }
    // An order whose Terms select another seller is never delivered by this one.
    let mut other = verified();
    other.terms.seller_wallet = OTHER_WALLET;
    assert_eq!(
        check_delivery(&delivery(), &other, &release, &SELLER_WALLET),
        Err(Skip::Terms)
    );
}

fn purchase() -> Purchase {
    Purchase {
        operator: [0x73; 32],
        order: 1 << 60,
        provider: 3,
        provider_name: "vpsbg".into(),
        hosting_profile_sha256: [0x77; 32],
        tenant_sha256: [0x74; 32],
        release_id: [0x75; 32],
        module_release_id: [0x76; 32],
        module_generation: (1 << 53) + 1,
        price: u128::MAX,
    }
}

/// GOSH Sandbox §§3-4, M C15.7 (R7 daughter class): the seller signs H(DaughterOrder) for the
/// exact open order, service, dedicated ordering wallet and module purchase; the R2 body keeps
/// the native R5 encodings with the canonical ServiceBinding nested.
#[test]
fn the_daughter_order_and_its_r2_body_are_exact() {
    let release = release();
    let order = verified();
    let seller = SigningKey::from_bytes(&[SELLER_KEY_SEED; 32]);
    let ordering = key(0x62);
    let service = service_of(&release, &seller.verifying_key().to_bytes());
    let (record, call) = daughter_order(&release, &order, &purchase(), &seller, &ordering).unwrap();
    let operator_order = sbc3::operator_order(
        &release.network,
        &release.market_package_vector,
        &[0x73; 32],
    )
    .unwrap();
    let ordering_wallet =
        sbc3::wallet(&release.network, &release.market_package_vector, &ordering).unwrap();
    assert_eq!(
        record,
        sandbox_records::DaughterOrder {
            network: release.network,
            order_contract: operator_order,
            order: 1 << 60,
            service,
            lease: order.order,
            lease_owner: order.terms.customer_pubkey,
            lease_nonce: order.nonce,
            lease_init_hash: order.init_hash,
            ordering_wallet,
            provider: 3,
            provider_name: "vpsbg".into(),
            hosting_profile_sha256: [0x77; 32],
            tenant_sha256: [0x74; 32],
            release_id: [0x75; 32],
            module_release_id: [0x76; 32],
            module_generation: (1 << 53) + 1,
            price: u128::MAX,
        }
    );
    assert_eq!(call.to, operator_order);
    assert_eq!(call.value, u128::MAX);
    let (method, fields) = fields_of_valued(&call);
    assert_eq!(method, crate::method_id("miner.order.order"));
    let body: Value = serde_json::from_slice(&fields).unwrap();
    let signature: [u8; 64] = hex::decode(body["authorization"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    seller
        .verifying_key()
        .verify_strict(
            &sandbox_records::crypto::sha256(&record.to_canonical()),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .expect("seller signature over H(DaughterOrder)");
    let binding = release.service_binding().to_canonical();
    let expected = serde_json::json!({
        "provider": 3,
        "provider_name": "vpsbg",
        "hosting_profile_sha256": "77".repeat(32),
        "tenant_sha256": "74".repeat(32),
        "release_id": "75".repeat(32),
        "service": hex::encode(service),
        "lease": "44".repeat(64),
        "lease_owner": hex::encode(order.terms.customer_pubkey),
        "lease_nonce": "09".repeat(32),
        "lease_init_hash": "19".repeat(32),
        "seller_pubkey": hex::encode(seller.verifying_key().to_bytes()),
        "ordering_pubkey": hex::encode(ordering),
        "module_release_id": "76".repeat(32),
        "module_generation": (1u64 << 53) + 1,
        "service_binding": serde_json::from_slice::<Value>(&binding).unwrap(),
        "authorization": hex::encode(signature),
    });
    assert_eq!(body, expected);
    // The u64 stays an exact JSON integer above 2^53.
    assert!(String::from_utf8(fields)
        .unwrap()
        .contains("\"module_generation\":9007199254740993"));
    // The ordering wallet must differ from the seller wallet.
    let same = seller.verifying_key().to_bytes();
    assert_eq!(
        daughter_order(&release, &order, &purchase(), &seller, &same).map(|_| ()),
        Err(Skip::Config)
    );
}

/// GOSH Sandbox §5, Extensions X12: the exact bytes that `call` encodes are the method's body,
/// whatever the method.
#[test]
fn every_encoded_call_sends_its_exact_bytes() {
    for method in ["sandbox.rekey", "sandbox.another"] {
        let sent = fields_of(&call(&[0x44; 64], method, b"exact"));
        assert_eq!(sent, (crate::method_id(method), b"exact".to_vec()));
    }
}

/// W1 with an attached value: the fields after the value entry.
fn fields_of_valued(call: &WalletCall) -> (u64, Vec<u8>) {
    let body = call.send_body(7).unwrap();
    let inner = &body[4..];
    let method = u64::from_le_bytes(inner[64..72].try_into().unwrap());
    assert_eq!(&inner[72..76], &1u32.to_le_bytes());
    let rest = &inner[76 + 4 + 16 + 16..];
    let len = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
    (method, rest[8..8 + len].to_vec())
}

/// §2 and AVM SDK `network.md` "Read accounts and events": the account read that guards the one
/// rental principal decodes the SDK's own readback vectors (`tests/sandbox/account-readback-
/// vectors.json`, AVM SDK `examples/wallet/account-readback-vectors.json`) exactly: every
/// malformed payload, and one whose data hash is not the BLAKE3 of its data, is an error, never
/// a missing account or a funded address.
#[test]
fn the_account_read_decodes_the_sdk_readback_vectors_strictly() {
    use crate::network::{account_state, read_account, Account};
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/sandbox/account-readback-vectors.json"
    ))
    .unwrap();
    let id = hex::decode(vectors["account_id"].as_str().unwrap()).unwrap();
    for vector in vectors["vectors"].as_array().unwrap() {
        let payload = hex::decode(vector["payload"].as_str().unwrap()).unwrap();
        let read = account_state(&payload, &id);
        let name = vector["name"].as_str().unwrap();
        match vector["expect"].as_str().unwrap() {
            "active" | "frozen" => {
                assert!(matches!(read, Some(Account::Initialized { .. })), "{name}")
            }
            "no_code" => assert!(
                matches!(read, Some(Account::Uninitialized { .. })),
                "{name}"
            ),
            "native" => assert_eq!(read, Some(Account::Absent), "{name}"),
            "malformed" | "data_hash_mismatch" => assert_eq!(read, None, "{name}"),
            other => panic!("{other}"),
        }
    }
    // The payload of another account is no answer for this address.
    let active = hex::decode(vectors["vectors"][0]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(account_state(&active, &[0x33; 32]), None);
    // S8.4: the storage used bytes, the storage last paid time and, with its option byte, the due
    // payment; P19: the frozen state.
    let paid = Rent {
        last_paid: 0x6b0a_d7d4,
        due: 0,
        bytes: 91,
        frozen: false,
    };
    let rent = |payload: &[u8]| read_account(payload, &id).unwrap().1;
    assert_eq!(rent(&active), Some(paid));
    let mut owing = active.clone();
    assert_eq!(owing[76], 0);
    owing.splice(76..77, [&[1][..], &9u128.to_le_bytes()].concat());
    assert_eq!(rent(&owing), Some(Rent { due: 9, ..paid }));
    let frozen = hex::decode(vectors["vectors"][2]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(
        rent(&frozen),
        Some(Rent {
            frozen: true,
            ..paid
        })
    );
    let native = hex::decode(vectors["vectors"][3]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(rent(&native), None);
}

/// §2, step 3: an account owes one SHELL base unit for each of its bytes and seconds since the last
/// storage phase and its earlier debt (AVM SDK `runtime-limits.md`, "Storage rent"); an order is
/// funded only if it still holds its payment after that rent at the time of its delivery.
#[test]
fn an_order_is_funded_after_the_rent_that_it_owes_at_its_delivery() {
    let storage = Rent {
        last_paid: 1_000,
        due: 7,
        bytes: 1_200,
        frozen: false,
    };
    for (at_s, owed) in [(999, 7), (1_000, 7), (1_001, 1_207), (4_600, 4_320_007)] {
        assert_eq!(storage.owed(at_s), Some(owed), "{at_s}");
        let needed = 50 + tee_market_api::PAYOUT_FEE + owed;
        assert!(funded(50, needed, &storage, at_s), "{at_s}");
        assert!(!funded(50, needed - 1, &storage, at_s), "{at_s}");
    }
    // Without a storage time nothing is known.
    assert_eq!(Rent::default().owed(1_000), None);
    assert!(!funded(50, u128::MAX, &Rent::default(), 1_000));
    assert!(!funded(u128::MAX, u128::MAX, &storage, 1_000));
}

#[test]
fn the_wallet_input_distinguishes_service_funding_from_configuration() {
    let seller_key = key(3);
    let service = service_address(&release(), &seller_key).unwrap();
    let config = SandboxConfigure {
        enabled: true,
        profile: profile(),
        min_price_per_minute: 5,
        slots: 1,
    };
    let mut event = crate::Event {
        id: vec![],
        source: SELLER_WALLET,
        name: "tee.wallet.sent".into(),
        data: json!({"to":hex::encode(service),"nonce":1}),
        block_time: 1,
    };
    let funding = crate::calls::send_body(&service, crate::method_id("receive"), 10, 5, &[]);
    open_wallet_send(&mut event, &funding).unwrap();
    assert_eq!(event.data["sandbox_configure"], false);
    assert!(event.data["sandbox_config"].is_null());

    let call = configure_call(&release(), &seller_key, &config).unwrap();
    open_wallet_send(&mut event, &call.send_body(5).unwrap()).unwrap();
    assert_eq!(event.data["sandbox_configure"], true);
    assert_eq!(
        event.data["sandbox_config"],
        hex::encode(config.to_canonical())
    );
}
