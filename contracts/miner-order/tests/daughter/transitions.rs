//! R2, R3 and R7 beside each other: the exact order body, the literal events, one disposition of
//! a held price, and messages that have no daughter record.
use super::*;
use avm_contract_sdk::EventValue::{Data, U128, U64};
use serde_json::{json, Value};

const SUCCESSOR: [u8; 32] = [0xe2; 32];
const TURNOVER: &str = r#"{"module_generation":1,"order":1}"#;
const ORDER_1: &str = r#"{"order":1}"#;

fn deliver(c: &mut Chain, body: &str) -> MessageOutput {
    c.call(store(), "miner.order.daughter_delivered", body, 0)
}

fn confirm(c: &mut Chain, body: &str) -> MessageOutput {
    c.call(nitro(), "miner.order.confirm_daughter_deletion", body, 0)
}

fn delete(c: &mut Chain) -> MessageOutput {
    c.call(wallet(6), "miner.order.delete_machine", ORDER_1, 0)
}

fn release(c: &mut Chain) -> MessageOutput {
    c.call(lease_at(), "miner.order.release_daughter", ORDER_1, 0)
}

fn refund(c: &mut Chain) -> MessageOutput {
    c.call(
        store(),
        "miner.order.transfer",
        TURNOVER,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    )
}

fn collect(c: &mut Chain) -> MessageOutput {
    c.call(
        wallet(6),
        "miner.order.transfer",
        ORDER_1,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    )
}

fn withdraw(c: &mut Chain, amount: u128) -> u32 {
    let body = format!(r#"{{"amount":{amount}}}"#);
    c.call(OWNER, "miner.order.transfer", &body, 0).status_code
}

fn retire(c: &mut Chain, at: u64) -> MessageOutput {
    let body = format!(r#"{{"release_id":"{}","retire_at":{at}}}"#, hex(&DAUGHTER));
    c.call(store(), "miner.order.retire_daughter", &body, 0)
}

/// `body` with one member replaced, or removed.
fn with(body: &str, member: &str, value: Option<Value>) -> String {
    let mut json: Value = serde_json::from_str(body).unwrap();
    let map = json.as_object_mut().unwrap();
    assert!(value.is_some() || map.contains_key(member), "{member}");
    map.remove(member);
    if let Some(value) = value {
        map.insert(member.into(), value);
    }
    json.sort_all_objects();
    json.to_string()
}

/// The success of a message that found nothing to do: no event, no message, the same state.
fn no_effect(c: &mut Chain, run: impl FnOnce(&mut Chain) -> MessageOutput) -> MessageOutput {
    let before = c.state.clone();
    let out = run(c);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    assert!(out.callback_intents.is_empty());
    assert_eq!(c.state, before);
    out
}

/// A refusal of a call that must also leave the state.
fn stays(c: &mut Chain, status: u32, run: impl FnOnce(&mut Chain) -> MessageOutput) {
    let before = c.state.clone();
    refused(&run(c), status);
    assert_eq!(c.state, before);
}

fn receipt(answer: u8) -> Vec<u8> {
    abi(format!(
        r#"{{"delivery_answer_sha256":"{}","module_generation":1,"order":1}}"#,
        hex(&[answer; 32])
    )
    .as_bytes())
}

/// The whole fields of the one event `name` of `out`.
fn record(out: &MessageOutput, name: &str, fields: &[(&str, EventValue)]) {
    let of: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    assert_eq!(of.len(), 1, "{name}: {out:?}");
    assert_eq!(of[0].fields_binary, common::event_fields(fields), "{name}");
}

fn without_vector(c: &mut Chain) {
    let mut json: Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    json.as_object_mut().unwrap().remove("vector").unwrap();
    c.state = abi(&[&c.state[4..36], &serde_json::to_vec(&json).unwrap()].concat());
}

fn service_in(wallet_id: &[u8; 32], package: &[u8; 32]) -> [u8; 64] {
    sbc3::StableServiceInit {
        network: DAPP,
        vector: vector(),
        seller_wallet_id: *wallet_id,
        order_package: *package,
    }
    .address(&binding().service_package)
    .unwrap()
}

fn lease_in(package: &[u8; 32]) -> [u8; 64] {
    sbc3::order_address(package, &pk(1), &[0xa5; 32], &[0xb6; 32])
}

/// An order body of the seller key 5 after `change`, signed for exactly its terms.
fn body_with(change: &dyn Fn(&mut DaughterOrder, &mut ServiceBinding)) -> String {
    let mut o = Purchase::new(1).signed();
    let mut b = binding();
    o.lease_nonce = [0xa5; 32];
    o.lease_init_hash = [0xb6; 32];
    o.tenant_sha256 = [0xc7; 32];
    o.lease = lease_in(&b.order_package);
    change(&mut o, &mut b);
    let record = sandbox_records::DaughterOrderV2 {
        order: o.clone(),
        seller_wallet_id: stable_id(5),
        ordering_wallet_id: stable_id(6),
        seller_generation: 1,
    };
    let sig = sk(5).sign(&record.sha256()).to_bytes();
    let mut body = json!({
        "authorization": hex(&sig),
        "hosting_profile_sha256": hex(&o.hosting_profile_sha256),
        "lease": hex(&o.lease), "lease_init_hash": hex(&o.lease_init_hash),
        "lease_nonce": hex(&o.lease_nonce), "lease_owner": hex(&o.lease_owner),
        "module_generation": o.module_generation,
        "module_release_id": hex(&o.module_release_id),
        "ordering_wallet_id": hex(&stable_id(6)), "provider": o.provider,
        "provider_name": o.provider_name, "release_id": hex(&o.release_id),
        "seller_wallet_id": hex(&stable_id(5)), "seller_generation":1,"version":2,"service": hex(&o.service),
        "service_binding": {"order_package": hex(&b.order_package),
            "service_package": hex(&b.service_package)},
        "tenant_sha256": hex(&o.tenant_sha256)
    });
    body.sort_all_objects();
    body.to_string()
}

fn order(c: &mut Chain, body: &str) -> MessageOutput {
    c.call(wallet(6), "miner.order.order", body, PRICE)
}

/// Canon Changes R7: the exact V2 order body has these 18 members and no other name.
#[test]
fn a_daughter_order_needs_each_of_its_eighteen_v2_members() {
    let mut c = Chain::admitted();
    let body = body_with(&|_, _| {});
    let json: Value = serde_json::from_str(&body).unwrap();
    let members: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
    assert_eq!(members.len(), 18);
    for member in &members {
        let value = json[member].clone();
        let gone = with(&body, member, None);
        stays(&mut c, 1002, |c| order(c, &gone));
        let renamed = with(&gone, &format!("{member}x"), Some(value));
        stays(&mut c, 1002, |c| order(c, &renamed));
    }
    assert_eq!(order(&mut c, &body).status_code, 0);
}

/// Canon Changes R7, R5: the name is ASCII of at most 16 bytes, the generation a JSON u64, and
/// each key, address and digest lowercase hexadecimal of its exact length without a prefix.
#[test]
fn a_daughter_order_takes_only_the_r5_encodings() {
    let mut c = Chain::admitted();
    let body = body_with(&|_, _| {});
    let name = "n".repeat(17);
    for (member, value) in [
        ("provider_name", json!("dumm\u{e9}")),
        ("provider_name", json!(name)),
        ("module_generation", json!("1")),
        ("module_generation", json!(-1)),
        ("provider", json!(65_536)),
    ] {
        let bad = with(&body, member, Some(value));
        stays(&mut c, 1002, |c| order(c, &bad));
    }
    let wide = body.replace(
        r#""module_generation":1"#,
        r#""module_generation":18446744073709551616"#,
    );
    assert_ne!(wide, body);
    stays(&mut c, 1002, |c| order(c, &wide));
    let json: Value = serde_json::from_str(&body).unwrap();
    for member in [
        "authorization",
        "hosting_profile_sha256",
        "lease",
        "lease_init_hash",
        "lease_nonce",
        "lease_owner",
        "module_release_id",
        "ordering_wallet_id",
        "release_id",
        "seller_wallet_id",
        "service",
        "tenant_sha256",
    ] {
        let good = json[member].as_str().unwrap();
        let upper = good.to_uppercase();
        assert_ne!(upper, good, "{member}");
        for bad in [
            upper,
            format!("0x{good}"),
            format!("0x{}", &good[2..]),
            good[2..].into(),
        ] {
            let bad = with(&body, member, Some(json!(bad)));
            stays(&mut c, 1002, |c| order(c, &bad));
        }
    }
    assert_eq!(order(&mut c, &body).status_code, 0);
}

/// Canon Changes R2, R7: an account without the initialized K1 vector is `not_ready` for an order
/// and for each transition of an order that it already has.
#[test]
fn without_the_init_vector_no_order_and_no_transition_is_ready() {
    let mut c = Chain::admitted();
    without_vector(&mut c);
    stays(&mut c, 1005, |c| order(c, &body_with(&|_, _| {})));

    let mut c = ordered();
    without_vector(&mut c);
    stays(&mut c, 1005, |c| retire(c, 2_000));
    stays(&mut c, 1005, |c| deliver(c, &delivered_body(1, 0xaa)));
    stays(&mut c, 1005, release);
    stays(&mut c, 1005, delete);
    stays(&mut c, 1005, |c| {
        confirm(c, &deletion_body(1, [0; 32], 2, MODULE, 1))
    });
}

/// Canon Changes R2: the opening is the admitted binding of this release; a well-formed opening of
/// another commitment is `unauthorized`, also with the service, lease and signature made for it.
#[test]
fn an_order_opens_the_binding_admitted_for_its_release() {
    let body = body_with(&|_, _| {});
    let mut c = Chain::new();
    assert_eq!(c.admit(DAUGHTER, [9; 32], MODULE, 1).status_code, 0);
    stays(&mut c, 1001, |c| order(c, &body));

    let mut c = Chain::admitted();
    let other_package = [0x45; 32];
    let foreign = |o: &mut DaughterOrder, b: &mut ServiceBinding| {
        b.order_package = other_package;
        o.service = service_in(&stable_id(5), &other_package);
        o.lease = lease_in(&other_package);
    };
    stays(&mut c, 1001, |c| order(c, &body_with(&foreign)));

    // A second release brings its own packages beside the first.
    let second = [0xd2; 32];
    let digest = sha256(
        &ServiceBinding {
            order_package: other_package,
            ..binding()
        }
        .to_canonical(),
    );
    assert_eq!(c.admit(second, digest, MODULE, 1).status_code, 0);
    stays(&mut c, 1001, |c| {
        order(c, &body_with(&|o, _| o.release_id = second))
    });
    assert_eq!(order(&mut c, &body).status_code, 0);
    let own = body_with(&|o, b| {
        foreign(o, b);
        o.release_id = second;
        o.order = 2;
    });
    assert_eq!(order(&mut c, &own).status_code, 0);
    assert_eq!(c.orders(), 2);
}

/// Canon Changes R2: the service is the canonical child in the stable seller Wallet DApp, and the provider name
/// is the one of the current entry of `provider`.
#[test]
fn an_order_names_the_service_in_its_own_dapp_and_the_entrys_name() {
    let mut c = Chain::admitted();
    let child = body_with(&|o, _| o.service[..32].copy_from_slice(&DAPP));
    stays(&mut c, 1001, |c| order(c, &child));
    assert_eq!(order(&mut c, &body_with(&|_, _| {})).status_code, 0);

    let mut c = Chain::new();
    let out = c.admit_profile(DAUGHTER, PROFILE, "other", binding_sha256(), MODULE, 1);
    assert_eq!(out.status_code, 0);
    let other = body_with(&|o, _| o.provider_name = "other".into());
    stays(&mut c, 1001, |c| order(c, &other));
}

/// Canon Changes R2: the seller signature is checked strictly: neither a key of small order that
/// the plain check accepts, nor a scalar that is not reduced.
#[test]
fn an_order_signature_is_checked_strictly() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let mut c = Chain::admitted();
    let good = body_with(&|_, _| {});

    let mut key = [0; 32];
    key[0] = 1;
    let mut lax = [0; 64];
    lax[0] = 1;
    let any = Signature::from_bytes(&lax);
    assert!(VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify(b"any", &any)
        .is_ok());
    // In the V2 route the existing owner-mode Wallet setter itself refuses
    // this old invalid test key, before it could become current authority.
    let (source, _, wallet_state, _) =
        stable_wallet_fixture_in(&c.market, owner_of(5), nonce_of(5), pk(5), NOW - 2);
    let mut set = Call::new(
        acc(source),
        Caller::Internal(acc(owner_of(5))),
        tee_market_api::method::WALLET_SET_OPERATIONAL_KEY,
        tee_market_api::Encode::to_body(&key),
        NOW,
    );
    set.balance = vec![(2, 1000 * tee_market_api::FEE_UNIT)];
    refused(&testing::call::<::wallet::Wallet>(&wallet_state, set), 1002);
    let weak = with(&good, "authorization", Some(json!(hex(&lax))));
    stays(&mut c, 1001, |c| order(c, &weak));

    // The group order, little-endian; S + L is the same scalar in another encoding.
    let group = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10u8,
    ];
    let json: Value = serde_json::from_str(&good).unwrap();
    let mut sig = support_bytes(json["authorization"].as_str().unwrap());
    let mut carry = 0;
    for (byte, l) in sig[32..].iter_mut().zip(group) {
        let sum = u16::from(*byte) + u16::from(l) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    let unreduced = with(&good, "authorization", Some(json!(hex(&sig))));
    stays(&mut c, 1001, |c| order(c, &unreduced));
    assert_eq!(order(&mut c, &good).status_code, 0);
}

fn support_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Canon Changes R2: the paid order keeps each of its terms, and its event names them.
#[test]
fn an_accepted_order_keeps_and_publishes_each_of_its_terms() {
    let mut c = Chain::admitted();
    let body = body_with(&|_, _| {});
    let out = order(&mut c, &body);
    let args: Value = serde_json::from_str(&body).unwrap();
    record(
        &out,
        "deploy.daughter.terms_v2",
        &[
            (
                "authorization",
                Data(support_bytes(args["authorization"].as_str().unwrap())),
            ),
            (
                "hosting_profile_sha256",
                Data(support_bytes(
                    args["hosting_profile_sha256"].as_str().unwrap(),
                )),
            ),
            (
                "lease_init_hash",
                Data(support_bytes(args["lease_init_hash"].as_str().unwrap())),
            ),
            (
                "lease_nonce",
                Data(support_bytes(args["lease_nonce"].as_str().unwrap())),
            ),
            (
                "lease_owner",
                Data(support_bytes(args["lease_owner"].as_str().unwrap())),
            ),
            ("order", U64(1)),
            (
                "tenant_sha256",
                Data(support_bytes(args["tenant_sha256"].as_str().unwrap())),
            ),
        ],
    );
    record(
        &out,
        "deploy.daughter.authority_v2",
        &[
            ("order", U64(1)),
            ("ordering_wallet_id", Data(stable_id(6).to_vec())),
            ("seller_generation", U64(1)),
            ("seller_operational_key", Data(pk(5).to_vec())),
            ("seller_wallet_id", Data(stable_id(5).to_vec())),
        ],
    );
    record(
        &out,
        "deploy.daughter.ordered",
        &[
            (
                "lease",
                avm_contract_sdk::EventValue::Address(AccountAddress {
                    dapp_id: lease_in(&[0x44; 32])[..32].try_into().unwrap(),
                    account_id: lease_in(&[0x44; 32])[32..].try_into().unwrap(),
                }),
            ),
            ("module_generation", U64(1)),
            ("module_release_id", Data(MODULE.to_vec())),
            ("order", U64(1)),
            ("provider", U64(7)),
            ("release_id", Data(DAUGHTER.to_vec())),
            ("service", Data(service(5).to_vec())),
            ("wallet", Data(address_bytes(wallet(6)))),
        ],
    );
    let json: Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    let kept = &json["daughters"][0];
    let bytes = |member: &str| -> Vec<u8> {
        let flat = |v: &Value| serde_json::from_value::<Vec<u8>>(v.clone()).unwrap();
        match &kept[member] {
            Value::Object(a) => [flat(&a["dapp_id"]), flat(&a["account_id"])].concat(),
            v => flat(v),
        }
    };
    assert_eq!(bytes("wallet"), address_bytes(wallet(6)));
    assert_eq!(bytes("seller_wallet"), address_bytes(wallet(5)));
    assert_eq!(bytes("service"), service(5));
    assert_eq!(bytes("lease"), lease_in(&[0x44; 32]));
    assert_eq!(bytes("tenant"), [0xc7; 32]);
    assert_eq!(bytes("profile"), PROFILE);
    assert_eq!(bytes("release_id"), DAUGHTER);
    assert_eq!(bytes("binding"), binding_sha256());
    assert_eq!(bytes("module_release_id"), MODULE);
    for (member, value) in [
        ("module_generation", json!(1)),
        ("order", json!(1)),
        ("provider", json!(7)),
        ("name", json!("dummy")),
        ("price", json!(100)),
        ("held", json!(true)),
    ] {
        assert_eq!(kept[member], value, "{member}");
    }
}

/// R7 and the event table: each transition publishes exactly these fields.
#[test]
fn each_transition_publishes_exactly_its_fields() {
    let digest = |b: u8| Data(vec![b; 32]);
    let mut c = ordered();
    let out = retire(&mut c, 1_005);
    record(
        &out,
        "tee.daughter_order.retiring",
        &[("release_id", digest(0xd1)), ("retire_at", U64(1_005))],
    );
    no_effect(&mut c, |c| retire(c, 1_005));
    record(
        &deliver(&mut c, &delivered_body(1, 0xaa)),
        "deploy.daughter.recorded",
        &[
            ("delivery_answer_sha256", digest(0xaa)),
            ("image_id_sha256", digest(0x82)),
            ("machine_id_sha256", digest(0x81)),
            ("module_generation", U64(1)),
            ("module_release_id", Data(MODULE.to_vec())),
            ("order", U64(1)),
            ("submitting_release_id", Data(MODULE.to_vec())),
        ],
    );
    let allocation = sha256(
        &Placement::Module {
            hosting_profile_sha256: PROFILE,
            module_operator: OWNER.account_id,
            order: 1,
            ordering_wallet: address_bytes(wallet(6)).try_into().unwrap(),
            provider: 7,
        }
        .to_canonical(),
    );
    record(
        &release(&mut c),
        "deploy.daughter.released",
        &[("allocation", Data(allocation.to_vec())), ("order", U64(1))],
    );
    record(
        &delete(&mut c),
        "deploy.delete.order",
        &[("delivery_answer_sha256", digest(0xaa)), ("order", U64(1))],
    );
    let completed = |outcome| {
        [
            ("answer_sha256", digest(0x99)),
            ("module_generation", U64(1)),
            ("module_release_id", Data(MODULE.to_vec())),
            ("order", U64(1)),
            ("outcome", U64(outcome)),
        ]
    };
    record(
        &confirm(&mut c, &deletion_body(1, [0xaa; 32], 0, MODULE, 1)),
        "deploy.delete.completed",
        &completed(0),
    );

    let mut c = ordered();
    record(
        &delete(&mut c),
        "deploy.delete.order",
        &[("delivery_answer_sha256", digest(0)), ("order", U64(1))],
    );
    record(
        &confirm(&mut c, &deletion_body(1, [0; 32], 2, MODULE, 1)),
        "deploy.delete.completed",
        &completed(2),
    );

    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
    record(
        &funded_turnover(&mut c),
        "deploy.daughter.refund_requested",
        &[("module_generation", U64(1)), ("order", U64(1))],
    );
    record(
        &refund(&mut c),
        "deploy.daughter.refund_sent",
        &[("amount", U128(100)), ("order", U64(1))],
    );
}

/// R7: a notice records only its own order, wallet, provider, release and original module pair;
/// the submitting release may be another one.
#[test]
fn a_delivery_notice_must_name_the_original_binding() {
    let good = delivered_body(1, 0xaa);
    let mut c = ordered();
    for (member, value) in [
        ("wallet", json!(hex(&address_bytes(wallet(9))))),
        ("provider", json!(8)),
        ("release_id", json!(hex(&[0xd2; 32]))),
        ("module_release_id", json!(hex(&SUCCESSOR))),
        ("module_generation", json!(2)),
    ] {
        let bad = with(&good, member, Some(value));
        stays(&mut c, 1001, |c| deliver(c, &bad));
        assert_eq!(withdraw(&mut c, 9_901), 1002);
    }
    let relayed = with(&good, "submitting_release_id", Some(json!(hex(&SUCCESSOR))));
    // Also after the successor serves (C1213): the price is the operator's, never the wallet's.
    c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
    let out = deliver(&mut c, &relayed);
    assert_eq!(names(&out), ["deploy.daughter.recorded"]);
    assert_eq!(out.callback_result_body, receipt(0xaa));
    assert_eq!(withdraw(&mut c, 9_901), 0);
    stays(&mut c, 1006, collect);
}

/// R7: the recorded machine and image hashes bind a repeated notice and the completion; the
/// completion also names the original wallet, provider and release.
#[test]
fn the_recorded_machine_and_image_bind_every_later_message() {
    let good = delivered_body(1, 0xaa);
    let done = deletion_body(1, [0xaa; 32], 0, MODULE, 1);
    let mut c = ordered();
    deliver(&mut c, &good);
    let other = Some(json!(hex(&[0x7f; 32])));
    for member in ["machine_id_sha256", "image_id_sha256"] {
        let bad = with(&good, member, other.clone());
        stays(&mut c, 1002, |c| deliver(c, &bad));
    }
    release(&mut c);
    delete(&mut c);
    for (member, value) in [
        ("machine_id_sha256", other.clone()),
        ("image_id_sha256", other.clone()),
        ("release_id", other),
        ("provider", Some(json!(8))),
        ("wallet", Some(json!(hex(&address_bytes(wallet(9)))))),
    ] {
        let bad = with(&done, member, value);
        stays(&mut c, 1001, |c| confirm(c, &bad));
    }
    let out = confirm(&mut c, &done);
    assert_eq!(names(&out), ["deploy.delete.completed"]);
}

/// R7: K3 decides the delivery cutoff. A certification after the local retirement is recorded,
/// unless a disposal request froze the undelivered order first.
#[test]
fn a_certification_is_recorded_after_the_local_retirement_but_not_after_a_disposal() {
    let mut c = ordered();
    retire(&mut c, u64::from(NOW) + 5);
    c.now = NOW + 6;
    let out = deliver(&mut c, &delivered_body(1, 0xaa));
    assert_eq!(names(&out), ["deploy.daughter.recorded"]);
    assert_eq!(withdraw(&mut c, 9_901), 0);

    let mut c = ordered();
    delete(&mut c);
    retire(&mut c, u64::from(NOW) + 5);
    c.now = NOW + 6;
    let out = no_effect(&mut c, |c| deliver(c, &delivered_body(1, 0xaa)));
    assert_eq!(out.callback_result_body, receipt(0xaa));
    // The disposal of an order bought before the retirement still completes.
    let out = confirm(&mut c, &deletion_body(1, [0; 32], 2, MODULE, 1));
    assert_eq!(names(&out), ["deploy.delete.completed"]);
    let out = collect(&mut c);
    assert_eq!(names(&out), ["deploy.daughter.refund_sent"]);
    assert_eq!(out.outbound_intents[0].destination, wallet(6));
    assert_eq!(out.outbound_intents[0].extra[0].amount, 100);
}

/// R7: the retirement stops new orders only: from `retire_at` on the wallet still deletes the
/// machine, undelivered or recorded, and the lease still releases it.
#[test]
fn a_retired_release_is_still_released_and_deleted() {
    for recorded in [false, true] {
        for late in [0, 1] {
            let mut c = ordered();
            if recorded {
                assert_eq!(deliver(&mut c, &delivered_body(1, 0xaa)).status_code, 0);
            }
            assert_eq!(retire(&mut c, u64::from(NOW) + 5).status_code, 0);
            c.now = NOW + 5 + late;
            refused(&Purchase::new(2).buy(&mut c, PRICE), 1802);
            if recorded {
                let out = release(&mut c);
                assert_eq!(
                    (out.status_code, names(&out)),
                    (0, vec!["deploy.daughter.released"])
                );
            }
            let out = delete(&mut c);
            assert_eq!(
                (out.status_code, names(&out)),
                (0, vec!["deploy.delete.order"])
            );
        }
    }
}

/// R7, G11: a foreclosed notice is answered with the exact receipt of its own bytes.
#[test]
fn a_notice_after_a_disposal_or_a_refund_gets_the_exact_receipt() {
    let mut c = ordered();
    refund(&mut c);
    let out = no_effect(&mut c, |c| deliver(c, &delivered_body(1, 0xaa)));
    assert_eq!(out.callback_result_body, receipt(0xaa));
    // The order number and the generation of a second order are its own.
    assert_eq!(Purchase::new(2).buy(&mut c, PRICE).status_code, 0);
    let out = deliver(&mut c, &delivered_body(2, 0xbb));
    let second = String::from_utf8(receipt(0xbb)[4..].to_vec()).unwrap();
    let second = second.replace(r#""order":1"#, r#""order":2"#);
    assert_eq!(out.callback_result_body, abi(second.as_bytes()));
}

/// Canon Changes R7: the lease's call brings only the order.
#[test]
fn a_release_body_carries_no_allocation_and_no_foreign_state() {
    let mut c = ordered();
    for body in [
        format!(r#"{{"allocation":"{}","order":1}}"#, hex(&[0x11; 32])),
        r#"{"order":1,"phase":"CLOSED"}"#.into(),
        "{}".into(),
    ] {
        stays(&mut c, 1002, |c| {
            c.call(lease_at(), "miner.order.release_daughter", &body, 0)
        });
    }
    assert_eq!(names(&release(&mut c)), ["deploy.daughter.released"]);
}

/// R3, R7: after the turnover refund the original release, request and completion are checked as
/// before, and none of them pays again or takes from another held price.
#[test]
fn a_cleanup_after_the_turnover_refund_completes_only_the_disposal() {
    for outcome in [0, 2] {
        let mut c = ordered();
        assert_eq!(Purchase::new(2).buy(&mut c, PRICE).status_code, 0);
        c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
        let out = refund(&mut c);
        assert_eq!(out.outbound_intents[0].extra[0].amount, 100);
        stays(&mut c, 1006, |c| {
            c.balance += tee_market_api::MINER_ORDER_COLLECT_FUNDING;
            let out = c.call(
                wallet(6),
                "miner.order.transfer",
                ORDER_1,
                tee_market_api::MINER_ORDER_COLLECT_FUNDING,
            );
            c.balance -= tee_market_api::MINER_ORDER_COLLECT_FUNDING;
            out
        });
        let done = deletion_body(1, [0; 32], outcome, MODULE, 1);
        stays(&mut c, 1005, |c| confirm(c, &done));
        stays(&mut c, 1001, |c| {
            c.call(wallet(9), "miner.order.delete_machine", ORDER_1, 0)
        });
        stays(&mut c, 1001, |c| {
            c.call(wallet(6), "miner.order.release_daughter", ORDER_1, 0)
        });
        assert_eq!(names(&release(&mut c)), ["deploy.daughter.released"]);
        assert_eq!(names(&delete(&mut c)), ["deploy.delete.order"]);
        let out = confirm(&mut c, &done);
        assert_eq!(names(&out), ["deploy.delete.completed"]);
        assert!(out.outbound_intents.is_empty());
        let json: Value =
            serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
                .unwrap();
        assert_eq!(json["daughters"].as_array().unwrap().len(), 1);
        stays(&mut c, 1006, collect);
        no_effect(&mut c, refund);
        // The other order's price stays held.
        assert_eq!(
            (withdraw(&mut c, 9_899), withdraw(&mut c, 9_898)),
            (1002, 0)
        );
    }
}

/// R7: the identical completion has no effect, before and after the one refund; another one is
/// `closed`.
#[test]
fn a_repeated_completion_changes_and_pays_nothing() {
    let mut c = ordered();
    delete(&mut c);
    let done = deletion_body(1, [0; 32], 2, MODULE, 1);
    assert_eq!(names(&confirm(&mut c, &done)), ["deploy.delete.completed"]);
    no_effect(&mut c, |c| confirm(c, &done));
    let other = with(&done, "answer_sha256", Some(json!(hex(&[0x98; 32]))));
    stays(&mut c, 1006, |c| confirm(c, &other));
    assert_eq!(collect(&mut c).outbound_intents[0].extra[0].amount, 100);
    no_effect(&mut c, |c| confirm(c, &done));
    stays(&mut c, 1006, collect);
}

/// R7: the disposition of the purchase module holds when it arrives after a successor serves.
#[test]
fn a_late_original_disposition_still_decides_the_held_price() {
    let late = |outcome| {
        let mut c = ordered();
        delete(&mut c);
        c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
        let done = deletion_body(1, [0; 32], outcome, MODULE, 1);
        let done = with(&done, "submitting_release_id", Some(json!(hex(&SUCCESSOR))));
        let out = confirm(&mut c, &done);
        assert_eq!(names(&out), ["deploy.delete.completed"]);
        c
    };
    let mut c = late(0);
    stays(&mut c, 1006, collect);
    assert_eq!(withdraw(&mut c, 9_901), 0);
    let mut c = late(2);
    assert_eq!(withdraw(&mut c, 9_901), 1002);
    assert_eq!(collect(&mut c).outbound_intents[0].extra[0].amount, 100);
}

/// R3, R7: a recorded delivery settled the price: no turnover, collection or completion, with
/// outcome 2 too, pays it a second time.
#[test]
fn a_recorded_delivery_has_no_second_price_disposition() {
    for outcome in [0, 2] {
        let mut c = ordered();
        deliver(&mut c, &delivered_body(1, 0xaa));
        c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
        stays(&mut c, 1006, collect);
        no_effect(&mut c, refund);
        release(&mut c);
        delete(&mut c);
        let out = confirm(&mut c, &deletion_body(1, [0xaa; 32], outcome, MODULE, 1));
        assert_eq!(names(&out), ["deploy.delete.completed"]);
        assert!(out.outbound_intents.is_empty());
        stays(&mut c, 1006, collect);
        no_effect(&mut c, refund);
        assert_eq!(withdraw(&mut c, 9_901), 0);
    }
    // The purchase pair's outcome 0 leaves nothing to a later turnover either.
    let mut c = ordered();
    assert_eq!(Purchase::new(2).buy(&mut c, PRICE).status_code, 0);
    delete(&mut c);
    confirm(&mut c, &deletion_body(1, [0; 32], 0, MODULE, 1));
    c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
    no_effect(&mut c, refund);
}

type Send = (AccountAddress, &'static str, String);

/// The R7 messages of order 1 from their right senders.
fn messages(answer: [u8; 32]) -> [Send; 5] {
    [
        (
            store(),
            "miner.order.daughter_delivered",
            delivered_body(1, 0xaa),
        ),
        (lease_at(), "miner.order.release_daughter", ORDER_1.into()),
        (wallet(6), "miner.order.delete_machine", ORDER_1.into()),
        (
            nitro(),
            "miner.order.confirm_daughter_deletion",
            deletion_body(1, answer, 2, MODULE, 1),
        ),
        (store(), "miner.order.transfer", TURNOVER.into()),
    ]
}

/// A paid miner order 1 of the wallet 6 beside an admitted daughter release.
fn miner_order() -> Chain {
    let mut c = Chain::admitted();
    let miner = [0xab; 32];
    let admit = format!(r#"{{"release_id":"{}"}}"#, hex(&miner));
    c.call(store(), "miner.order.admit", &admit, 0);
    let body = format!(r#"{{"provider":7,"release_id":"{}"}}"#, hex(&miner));
    assert_eq!(order(&mut c, &body).status_code, 0);
    c
}

/// R7: a miner order never enters these transitions, and a settled daughter order answers the
/// same way: no effect, and for a notice its exact receipt.
#[test]
fn an_order_without_a_daughter_record_answers_every_r7_message_alike() {
    let mut settled = ordered();
    deliver(&mut settled, &delivered_body(1, 0xaa));
    release(&mut settled);
    delete(&mut settled);
    confirm(&mut settled, &deletion_body(1, [0xaa; 32], 0, MODULE, 1));
    for mut c in [miner_order(), settled] {
        for (from, name, body) in messages([0xaa; 32]) {
            let out = no_effect(&mut c, |c| c.call(from, name, &body, 0));
            let answer = if name == "miner.order.daughter_delivered" {
                receipt(0xaa)
            } else {
                Vec::new()
            };
            assert_eq!(out.callback_result_body, answer, "{name}");
        }
    }
}

/// R7: the sender, the native kind of the message and the body are checked before the order is
/// looked up, so an order without a record does not hide a refusal.
#[test]
fn an_order_without_a_daughter_record_still_checks_sender_and_body() {
    let mut c = miner_order();
    for (index, from) in [(0, nitro()), (3, store()), (4, wallet(6))] {
        let (_, name, body) = messages([0; 32])[index].clone();
        stays(&mut c, 1001, |c| c.call(from, name, &body, 0));
    }
    let mut all = messages([0; 32]).to_vec();
    all[4] = (
        store(),
        "miner.order.retire_daughter",
        format!(r#"{{"release_id":"{}","retire_at":2000}}"#, hex(&DAUGHTER)),
    );
    for (from, name, body) in all {
        let bad = with(&body, "extra", Some(json!(1)));
        stays(&mut c, 1002, |c| c.call(from, name, &bad, 0));
        let answer = CallbackHeader {
            cause_msg_hash: [7; 32],
            cause_address: ORDER,
            status_code: 0,
        };
        stays(&mut c, 1001, |c| {
            c.raw(from, method(name), abi(body.as_bytes()), 0, Some(answer))
        });
        let mut call = Call::new(
            ORDER,
            Caller::External(from.account_id),
            method(name),
            abi(body.as_bytes()),
            NOW,
        );
        call.balance = vec![(2, c.balance)];
        refused(&testing::call::<MinerOrder>(&c.state, call), 1001);
    }
}

/// R5, R7: the bodies of a notice, a completion and a retirement are exact.
#[test]
fn the_r7_bodies_take_only_the_r5_encodings() {
    let mut c = ordered();
    let retiring = format!(r#"{{"release_id":"{}","retire_at":2000}}"#, hex(&DAUGHTER));
    let bodies: [Send; 3] = [
        (
            store(),
            "miner.order.daughter_delivered",
            delivered_body(1, 0xaa),
        ),
        (
            nitro(),
            "miner.order.confirm_daughter_deletion",
            deletion_body(1, [0; 32], 2, MODULE, 1),
        ),
        (store(), "miner.order.retire_daughter", retiring),
    ];
    for (from, name, body) in &bodies {
        let json: Value = serde_json::from_str(body).unwrap();
        let mut bad: Vec<_> = json
            .as_object()
            .unwrap()
            .keys()
            .map(|member| with(body, member, None))
            .collect();
        bad.push(with(body, "x", Some(json!(1))));
        let upper = json!(hex(&DAUGHTER).to_uppercase());
        bad.push(with(body, "release_id", Some(upper)));
        if json.get("order").is_some() {
            bad.push(with(body, "order", Some(json!("1"))));
            bad.push(body.replace(r#""order":1,"#, r#""order":18446744073709551616,"#));
            bad.push(with(body, "provider", Some(json!(65_536))));
            bad.push(with(body, "wallet", Some(json!(hex(&[6; 32])))));
        } else {
            bad.push(body.replace("2000", "18446744073709551616"));
            bad.push(with(body, "retire_at", Some(json!("2000"))));
        }
        for bad in bad {
            assert_ne!(&bad, body);
            stays(&mut c, 1002, |c| c.call(*from, name, &bad, 0));
        }
    }
    // The largest provider is well formed (it is not this order's), and so is the largest time.
    for (from, name, body) in &bodies[..2] {
        let largest = with(body, "provider", Some(json!(65_535)));
        if *name == "miner.order.confirm_daughter_deletion" {
            delete(&mut c);
        }
        stays(&mut c, 1001, |c| c.call(*from, name, &largest, 0));
    }
    let out = retire(&mut c, u64::MAX - 1);
    assert_eq!(out.event_intents.len(), 1);
    let out = retire(&mut c, u64::MAX);
    assert_eq!(out.event_intents.len(), 1);
}

/// Extensions X13: a turnover request that brings more than its funding to an Order without money
/// of its own sends the same single request.
#[test]
fn a_turnover_request_may_bring_more_than_its_funding() {
    let send = |more: u128| {
        let mut c = ordered();
        c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
        let value = tee_market_api::MINER_ORDER_COLLECT_FUNDING + more;
        c.balance = PRICE + value;
        let out = c.call(wallet(6), "miner.order.transfer", ORDER_1, value);
        assert_eq!(out.status_code, 0);
        assert_eq!(names(&out), ["deploy.daughter.refund_requested"]);
        out.outbound_intents
    };
    let exact = send(0);
    assert_eq!(exact.len(), 1);
    assert_eq!(send(1), exact);
    assert_eq!(send(1_000_000), exact);
}

/// G11: the recording and callback messages of the order contract run isolated.
#[test]
fn the_built_descriptor_isolates_each_message() {
    let manifest = include_str!("../../avm-contract.toml");
    let mode = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("execution_mode"));
    assert_eq!(mode, Some(r#"execution_mode = "message_isolated""#));
}

/// Security Protocol S7: each daughter event stays within the 500 bytes of one AVM event, with the
/// longest provider name and the largest numbers.
#[test]
fn the_daughter_events_fit_one_avm_event() {
    let longest = "p".repeat(16);
    let mut c = Chain::new();
    let mut outputs = vec![c.call(OWNER, "miner.order.set_hosting", &hosting(), 0)];
    let digest = binding_sha256();
    let too_long = "p".repeat(17);
    refused(
        &c.admit_profile(DAUGHTER, PROFILE, &too_long, digest, MODULE, u64::MAX),
        1002,
    );
    outputs.push(c.admit_profile(DAUGHTER, PROFILE, &longest, digest, MODULE, u64::MAX));
    outputs.push(retire(&mut c, u64::MAX - 1));

    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
    assert_eq!(funded_turnover(&mut c).status_code, 0);
    let refusal = CallbackHeader {
        cause_msg_hash: [0x77; 32],
        cause_address: ORDER,
        status_code: u32::MAX,
    };
    let handler = method("miner.order.transfer");
    outputs.push(c.raw(store(), handler, Vec::new(), 0, Some(refusal)));
    let sizes: Vec<_> = outputs
        .iter()
        .flat_map(|out| {
            out.event_intents
                .iter()
                .map(|event| (event.event_name.as_str(), testing::event_size(event)))
        })
        .collect();
    let named = [
        "miner.order.hosting_v2",
        "miner.order.hosting_list",
        "tee.daughter_order.admitted",
        "tee.daughter_order.retiring",
        "tee.call.failed",
    ];
    assert_eq!(sizes.iter().map(|s| s.0).collect::<Vec<_>>(), named);
    // Topic, name, field names and values, counted by hand for the longest of them.
    assert_eq!(sizes[2].1, 64 + 27 + 101 + 32 * 4 + 16 + 8);
    assert!(sizes.iter().all(|s| s.1 <= 500), "{sizes:?}");
}

fn upgraded(c: &mut Chain) {
    let body = [&b"ACUG"[..], &[0x71; 32], &[0x72; 32], &[0; 4]].concat();
    let before = c.state.clone();
    let id = avm_contract_sdk::CODE_UPGRADE_METHOD_ID;
    let out = c.raw(OWNER, id, body, 0, None);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert!(out.code_upgrade_intent.is_some());
    assert_eq!(c.state, before);
}

/// K4: an upgrade with a paid, a delivered and a deleting daughter order open changes no later
/// outcome, recipient or amount.
#[test]
fn an_upgrade_keeps_every_open_daughter_order() {
    let run = |upgrade: bool| {
        let mut outputs = Vec::new();
        // Paid and turned over; delivered, released and deleted; deleting before any delivery.
        for case in 0..3 {
            let mut c = ordered();
            match case {
                1 => assert_eq!(deliver(&mut c, &delivered_body(1, 0xaa)).status_code, 0),
                2 => assert_eq!(delete(&mut c).status_code, 0),
                _ => {}
            }
            if upgrade {
                upgraded(&mut c);
            }
            let mut last = match case {
                0 => {
                    c.admit(DAUGHTER, binding_sha256(), SUCCESSOR, 2);
                    vec![funded_turnover(&mut c), refund(&mut c)]
                }
                1 => vec![
                    release(&mut c),
                    delete(&mut c),
                    confirm(&mut c, &deletion_body(1, [0xaa; 32], 0, MODULE, 1)),
                ],
                _ => vec![
                    confirm(&mut c, &deletion_body(1, [0; 32], 2, MODULE, 1)),
                    collect(&mut c),
                ],
            };
            assert!(last.iter().all(|out| out.status_code == 0), "{last:?}");
            outputs.append(&mut last);
            outputs.push(c.call(OWNER, "miner.order.set_hosting", &hosting(), 0));
        }
        outputs
    };
    let outputs = run(true);
    assert_eq!(outputs, run(false));
    for refunded in [&outputs[1], &outputs[8]] {
        let [sent] = &refunded.outbound_intents[..] else {
            panic!("one refund: {refunded:?}")
        };
        assert_eq!(sent.destination, wallet(6));
        assert_eq!(sent.extra[0].amount, PRICE);
    }
}

#[path = "transitions/authority.rs"]
mod authority;
