#![cfg(feature = "nitro")]
//! V12 for module daughters (GOSH Sandbox canon changes C10.2 and C10.3, TDA2/TDD1):
//! independently encoded vectors and the exact notifications.
mod support;
use avm_contract_sdk::{AccountAddress, EventValue, MessageOutput};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::*;

/// The module release that signed the original answers and the current one.
const ORIGINAL: [u8; 32] = [0xa1; 32];
const CURRENT: [u8; 32] = [0xa2; 32];
const DAUGHTER: [u8; 32] = [0xd1; 32];
const HARDWARE: [u8; 32] = [0x56; 32];
const ORDER: u64 = 7;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn pk(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}
/// K1: the order contract of `operator` in the GOSH DApp.
fn order_of(operator: [u8; 32]) -> AccountAddress {
    let i = PACKAGES.iter().position(|n| *n == "miner_order").unwrap();
    let mut data = b"AVM_ACCOUNT_ID".to_vec();
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&package_ids()[32 * i..32 * (i + 1)]);
    data.extend_from_slice(&operator);
    data.extend_from_slice(&(b"miner.order".len() as u16).to_le_bytes());
    data.extend_from_slice(b"miner.order");
    data.extend_from_slice(blake3::hash(&package_ids()).as_bytes());
    AccountAddress {
        dapp_id: DAPP,
        account_id: *blake3::hash(&data).as_bytes(),
    }
}
fn reg(release: [u8; 32], epoch: u64) -> Vec<u8> {
    [&OPERATOR[..], &release, &epoch.to_le_bytes()].concat()
}
fn fixture() -> Fixture {
    let mut f = Fixture::new();
    for release in [ORIGINAL, CURRENT] {
        let admit = json!({"release_id":hex::encode(release),"measurements":{"pcr0":[]},"csp_ids":[],"module":true});
        assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    }
    f
}
fn text(a: &mut Vec<u8>, s: &str) {
    a.push(s.len() as u8);
    a.extend_from_slice(s.as_bytes());
}

/// The TDA2 fields after `attempt`.
#[derive(Clone)]
struct Inserted {
    order_contract: [u8; 64],
    provider: u16,
    release: [u8; 32],
    generation: u64,
    mode: u8,
    original: [u8; 32],
    boot: [u8; 32],
}
fn inserted(mode: u8, success: bool) -> Inserted {
    Inserted {
        order_contract: address_bytes(order_of(OPERATOR)).try_into().unwrap(),
        provider: 3,
        release: DAUGHTER,
        generation: 2,
        mode,
        original: if mode == 1 { [0x0a; 32] } else { [0; 32] },
        boot: if success { [0xb0; 32] } else { [0; 32] },
    }
}
/// An independently encoded TDA2 of module key `seed` and release `release`.
fn tda2(seed: u8, release: [u8; 32], attempt: u32, i: &Inserted, success: bool) -> Vec<u8> {
    let mut a = b"TDA2".to_vec();
    a.extend_from_slice(&pk(seed));
    a.extend_from_slice(&release);
    a.extend_from_slice(&address_bytes(WALLET));
    a.extend_from_slice(&ORDER.to_be_bytes());
    a.extend_from_slice(&attempt.to_be_bytes());
    a.extend_from_slice(&i.order_contract);
    a.extend_from_slice(&i.provider.to_be_bytes());
    a.extend_from_slice(&i.release);
    a.extend_from_slice(&i.generation.to_be_bytes());
    a.push(i.mode);
    a.extend_from_slice(&i.original);
    a.extend_from_slice(&i.boot);
    a.push(0); // no deletion failures
    if success {
        a.push(0);
        let mut p = b"TDC1".to_vec();
        p.extend_from_slice(&pk(seed));
        p.extend_from_slice(&release);
        let mut provider = [0u8; 16];
        provider[..5].copy_from_slice(b"dummy");
        p.extend_from_slice(&provider);
        p.extend_from_slice(&Sha256::digest(b"machine"));
        p.extend_from_slice(&HARDWARE);
        p.extend_from_slice(&(NOW as u64).to_be_bytes());
        let sig = key(seed).sign(&Sha256::digest(&p)).to_bytes();
        a.extend_from_slice(&p);
        a.extend_from_slice(&sig);
        text(&mut a, "machine-1");
        text(&mut a, "8.8.8.8");
        text(&mut a, "image-1");
    } else {
        a.push(1);
        let mut code = [0; 32];
        code[..9].copy_from_slice(b"restarted");
        a.extend_from_slice(&code);
        a.push(3);
        text(&mut a, "machine-1");
        text(&mut a, "image-1");
    }
    a
}
/// An independently encoded TDD1.
fn tdd1(seed: u8, release: [u8; 32], delivered: bool, outcome: u8) -> Vec<u8> {
    let mut a = b"TDD1".to_vec();
    a.extend_from_slice(&pk(seed));
    a.extend_from_slice(&release);
    a.extend_from_slice(&2u64.to_be_bytes());
    a.extend_from_slice(&address_bytes(order_of(OPERATOR)));
    a.extend_from_slice(&address_bytes(WALLET));
    a.extend_from_slice(&ORDER.to_be_bytes());
    a.extend_from_slice(&3u16.to_be_bytes());
    a.extend_from_slice(&DAUGHTER);
    for h in [[0x0a; 32], [0x0b; 32], [0x0c; 32]] {
        a.extend_from_slice(if delivered { &h } else { &[0; 32] });
    }
    a.push(outcome);
    assert_eq!(a.len(), 343);
    a
}
/// The fresh V12 input {answer, answer_sig}; a relay adds the current key `seed` and `relay`.
fn body(seed: u8, answer: &[u8], signer: u8, relay: Option<&str>) -> Value {
    let mut b = json!({"answer":hex::encode(answer),
        "answer_sig":hex::encode(key(signer).sign(&Sha256::digest(answer)).to_bytes())});
    if let Some(r) = relay {
        b["module_pubkey"] = hex::encode(pk(seed)).into();
        b["relay"] = r.into();
    }
    b
}
/// A new answer from the module key 0x11 registered with `ORIGINAL`.
fn send(f: &mut Fixture, answer: &[u8]) -> MessageOutput {
    f.deploy_answer(
        wallet_address(&pk(0x11)),
        &reg(ORIGINAL, 0),
        &body(0x11, answer, 0x11, None),
    )
}
/// A relay by the current module key 0x22 registered with `CURRENT`.
fn relay(f: &mut Fixture, answer: &[u8], mode: &str) -> MessageOutput {
    f.deploy_answer(
        wallet_address(&pk(0x22)),
        &reg(CURRENT, 0),
        &body(0x22, answer, 0x11, Some(mode)),
    )
}
fn sent(output: &MessageOutput, i: usize, name: &str, to: AccountAddress) -> Value {
    let m = &output.outbound_intents[i];
    assert_eq!(m.destination, to);
    assert_eq!(m.method_id, method(name));
    // G6: each daughter notification carries the measured receiver reserve; AVM selects the route.
    if name.starts_with("miner.order.") {
        assert_eq!(m.fuel_fee_shells, tee_verifier_contract::NOTIFY_RESERVE);
    }
    assert_eq!(
        u32::from_le_bytes(m.body[..4].try_into().unwrap()) as usize,
        m.body.len() - 4
    );
    serde_json::from_slice(&m.body[4..]).unwrap()
}
fn callback_on(output: &MessageOutput, i: usize, name: &str) {
    assert!(output
        .callback_intents
        .iter()
        .any(|c| c.outbound_index == i as u32 && c.handler_method_id == method(name)));
}
fn names(output: &MessageOutput) -> Vec<&str> {
    output
        .event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}
fn delivered(answer: &[u8], submitting: [u8; 32]) -> Value {
    json!({"order_contract":hex::encode(address_bytes(order_of(OPERATOR))),"order":ORDER,
        "wallet":hex::encode(address_bytes(WALLET)),"provider":3,"release_id":hex::encode(DAUGHTER),
        "machine_id_sha256":hex::encode(Sha256::digest(b"machine-1")),
        "image_id_sha256":hex::encode(Sha256::digest(b"image-1")),
        "delivery_answer_sha256":hex::encode(Sha256::digest(answer)),
        "module_release_id":hex::encode(ORIGINAL),"module_generation":2,
        "submitting_release_id":hex::encode(submitting)})
}
fn deletion(answer: &[u8], delivered: bool, outcome: u8, submitting: [u8; 32]) -> Value {
    let h = |b: u8| hex::encode(if delivered { [b; 32] } else { [0; 32] });
    json!({"order":ORDER,"wallet":hex::encode(address_bytes(WALLET)),"provider":3,
        "release_id":hex::encode(DAUGHTER),"delivery_answer_sha256":h(0x0a),"machine_id_sha256":h(0x0b),
        "image_id_sha256":h(0x0c),"answer_sha256":hex::encode(Sha256::digest(answer)),"outcome":outcome,
        "module_release_id":hex::encode(ORIGINAL),"module_generation":2,
        "submitting_release_id":hex::encode(submitting)})
}

#[test]
fn a_mode_0_success_summarises_updates_w6_and_notifies_k3() {
    let mut f = fixture();
    let answer = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let before = f.state.clone();
    let out = send(&mut f, &answer);
    assert_eq!(names(&out), ["deploy.result"], "no deploy.success for TDA2");
    let summary = &out.event_intents[0];
    let fields = summary_fields(summary);
    assert_eq!(fields["kind"], 0u64.to_le_bytes().to_vec());
    assert_eq!(fields["answer_sha256"], Sha256::digest(&answer).to_vec());
    assert_eq!(
        fields["machine_id_sha256"],
        Sha256::digest(b"machine-1").to_vec()
    );
    let b = body(0x11, &answer, 0x11, None);
    assert_eq!(
        sent(&out, 0, "deploy.order.success", WALLET),
        json!({"order":ORDER,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pk(0x11)),"answer":b["answer"],"answer_sig":b["answer_sig"],
            "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
    );
    assert_eq!(
        sent(&out, 1, "miner.order.daughter_delivered", store()),
        delivered(&answer, ORIGINAL)
    );
    assert_eq!(out.callback_intents.len(), 1);
    callback_on(&out, 1, "miner.order.daughter_delivered");
    assert_eq!(f.state, before);
}

/// The event fields by name.
fn summary_fields(
    e: &avm_contract_sdk::EventIntent,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    let b = &e.fields_binary;
    let n = u16::from_le_bytes([b[0], b[1]]);
    let mut i = 4;
    let mut out = std::collections::BTreeMap::new();
    for _ in 0..n {
        let name = usize::from(u16::from_le_bytes([b[i], b[i + 1]]));
        let len = usize::from(u16::from_le_bytes([b[i + 3], b[i + 4]]));
        i += 5;
        let key = String::from_utf8(b[i..i + name].to_vec()).unwrap();
        out.insert(key, b[i + name..i + name + len].to_vec());
        i += name + len;
    }
    out
}

#[test]
fn a_mode_0_failure_is_an_ordinary_attempt_without_a_k3_notice() {
    let mut f = fixture();
    let answer = tda2(0x11, ORIGINAL, 1, &inserted(0, false), false);
    let out = send(&mut f, &answer);
    assert_eq!(names(&out), ["deploy.result"]);
    assert_eq!(
        summary_fields(&out.event_intents[0])["kind"],
        1u64.to_le_bytes().to_vec()
    );
    assert_eq!(out.outbound_intents.len(), 1);
    sent(&out, 0, "deploy.order.failure", WALLET);
    assert!(out.callback_intents.is_empty());
}

#[test]
fn a_mode_1_recheck_updates_w6_and_emits_only_the_recheck_digest() {
    let mut f = fixture();
    let answer = tda2(0x11, ORIGINAL, 1, &inserted(1, true), true);
    let out = send(&mut f, &answer);
    event(
        &out,
        "deploy.daughter.rechecked",
        vec![(
            "answer_sha256",
            EventValue::Data(Sha256::digest(&answer).to_vec()),
        )],
    );
    assert_eq!(out.event_intents.len(), 1);
    let e = &out.event_intents[0];
    assert_eq!(
        e.topics.iter().map(Vec::len).sum::<usize>()
            + e.event_name.len()
            + "answer_sha256".len()
            + 32,
        134
    );
    // W6 to the ordering wallet in the same transaction carries the DeployCert hardware.
    assert_eq!(out.outbound_intents.len(), 1);
    let b = body(0x11, &answer, 0x11, None);
    assert_eq!(
        sent(&out, 0, "deploy.order.success", WALLET),
        json!({"order":ORDER,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pk(0x11)),"answer":b["answer"],"answer_sig":b["answer_sig"],
            "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
    );
    assert!(out.callback_intents.is_empty());
    // The historical five-field input predates daughter answers.
    let mut historical = b.clone();
    historical["order"] = ORDER.into();
    historical["wallet"] = support::address(WALLET);
    historical["module_pubkey"] = hex::encode(pk(0x11)).into();
    let refused_out = f.deploy_answer(wallet_address(&pk(0x11)), &reg(ORIGINAL, 0), &historical);
    assert_eq!(refused_out.status_code, 1002);
}

#[test]
fn every_malformed_tda2_field_is_refused() {
    let mut f = fixture();
    let good = inserted(0, true);
    let mut cases: Vec<Vec<u8>> = Vec::new();
    // Mode outside 0 and 1; mode 0 with an original hash.
    let mut i = good.clone();
    i.mode = 2;
    cases.push(tda2(0x11, ORIGINAL, 1, &i, true));
    let mut i = good.clone();
    i.original = [1; 32];
    cases.push(tda2(0x11, ORIGINAL, 1, &i, true));
    // Boot hash zero exactly for a failure.
    let mut i = good.clone();
    i.boot = [0; 32];
    cases.push(tda2(0x11, ORIGINAL, 1, &i, true));
    cases.push(tda2(0x11, ORIGINAL, 1, &good, false));
    // Mode 1: success only, attempt 1, nonzero original.
    cases.push(tda2(0x11, ORIGINAL, 1, &inserted(1, false), false));
    cases.push(tda2(0x11, ORIGINAL, 2, &inserted(1, true), true));
    let mut i = inserted(1, true);
    i.original = [0; 32];
    cases.push(tda2(0x11, ORIGINAL, 1, &i, true));
    // Order zero in either mode.
    for mode in [0, 1] {
        let mut a = tda2(0x11, ORIGINAL, 1, &inserted(mode, true), true);
        a[132..140].copy_from_slice(&0u64.to_be_bytes());
        cases.push(a);
    }
    let a = tda2(0x11, ORIGINAL, 1, &good, true);
    // Truncated in the inserted fields, in the tail, and a trailing byte.
    cases.push(a[..144 + 100].to_vec());
    cases.push(a[..a.len() - 1].to_vec());
    cases.push([a.clone(), vec![0]].concat());
    cases.push(a[..4].to_vec());
    // Magic and a TDA1 tail fault (unknown kind).
    let mut m = a.clone();
    m[3] = b'3';
    cases.push(m);
    let mut k = a.clone();
    k[144 + 171 + 1] = 2;
    cases.push(k);
    // A private endpoint is not a public literal.
    let mut p = a.clone();
    let at = p.windows(7).position(|w| w == b"8.8.8.8").unwrap();
    p[at..at + 7].copy_from_slice(b"10.0.01");
    cases.push(p);
    for answer in cases {
        refused(&send(&mut f, &answer), 1002);
    }
    // Relay on a TDA1 answer, an unknown relay and dispose on a TDA2.
    let mut tda1 = tda2(0x11, ORIGINAL, 1, &good, true);
    tda1.drain(144..144 + 171);
    tda1[..4].copy_from_slice(b"TDA1");
    for (answer, mode) in [(&tda1, "certify"), (&a, "other"), (&a, "dispose")] {
        refused(&relay(&mut f, answer, mode), 1002);
    }
    refused(
        &relay(
            &mut f,
            &tda2(0x11, ORIGINAL, 1, &inserted(1, true), true),
            "certify",
        ),
        1002,
    );
    refused(
        &relay(
            &mut f,
            &tda2(0x11, ORIGINAL, 1, &inserted(0, false), false),
            "record",
        ),
        1002,
    );
}

#[test]
fn a_new_daughter_answer_needs_the_registration_sender_epoch_lineage_and_signature() {
    let mut f = fixture();
    let a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let b = body(0x11, &a, 0x11, None);
    refused(&f.deploy_answer(WALLET, &reg(ORIGINAL, 0), &b), 1001);
    refused(
        &f.deploy_answer(wallet_address(&pk(0x11)), &reg(CURRENT, 0), &b),
        1103,
    );
    refused(
        &f.deploy_answer(wallet_address(&pk(0x11)), &reg(ORIGINAL, 1), &b),
        1103,
    );
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(ORIGINAL, 0),
            &body(0x11, &a, 0x12, None),
        ),
        1103,
    );
    // The signed order contract is not the registered operator's.
    let mut i = inserted(0, true);
    i.order_contract = address_bytes(order_of([0x0f; 32])).try_into().unwrap();
    refused(&send(&mut f, &tda2(0x11, ORIGINAL, 1, &i, true)), 1103);
    // No duplicate outer order, wallet or key.
    for (k, v) in [("order", json!(ORDER)), ("wallet", address(WALLET))] {
        let mut other = b.clone();
        other[k] = v;
        refused(
            &f.deploy_answer(wallet_address(&pk(0x11)), &reg(ORIGINAL, 0), &other),
            1002,
        );
    }
    let d = tdd1(0x11, ORIGINAL, true, 0);
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(CURRENT, 0),
            &body(0x11, &d, 0x11, None),
        ),
        1103,
    );
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(ORIGINAL, 0),
            &body(0x11, &d, 0x12, None),
        ),
        1103,
    );
}

#[test]
fn tdd1_emits_its_result_and_confirms_only_outcomes_0_and_2() {
    let mut f = fixture();
    for (delivered, outcome) in [(true, 0), (false, 0), (false, 2), (true, 1), (false, 1)] {
        let a = tdd1(0x11, ORIGINAL, delivered, outcome);
        let before = f.state.clone();
        let out = send(&mut f, &a);
        event(
            &out,
            "deploy.delete.result",
            vec![
                (
                    "answer_sha256",
                    EventValue::Data(Sha256::digest(&a).to_vec()),
                ),
                ("outcome", EventValue::U64(outcome.into())),
            ],
        );
        assert_eq!(out.event_intents.len(), 1);
        if outcome == 1 {
            assert!(out.outbound_intents.is_empty(), "TDD1 never updates W6");
            assert!(out.callback_intents.is_empty());
        } else {
            assert_eq!(out.outbound_intents.len(), 1);
            assert_eq!(
                sent(
                    &out,
                    0,
                    "miner.order.confirm_daughter_deletion",
                    order_of(OPERATOR)
                ),
                deletion(&a, delivered, outcome, ORIGINAL)
            );
            callback_on(&out, 0, "miner.order.confirm_daughter_deletion");
        }
        assert_eq!(f.state, before);
    }
    let good = tdd1(0x11, ORIGINAL, true, 0);
    let mut cases = vec![
        good[..342].to_vec(),
        [good.clone(), vec![0]].concat(),
        tdd1(0x11, ORIGINAL, true, 2),
        tdd1(0x11, ORIGINAL, true, 3),
    ];
    let mut m = good.clone();
    m[0] = b'X';
    cases.push(m);
    // Mixed zero and nonzero delivery hashes.
    for at in [246, 278, 310] {
        let mut z = good.clone();
        z[at..at + 32].copy_from_slice(&[0; 32]);
        cases.push(z);
    }
    let mut o = good.clone();
    o[204..212].copy_from_slice(&0u64.to_be_bytes());
    cases.push(o);
    for a in cases {
        refused(&send(&mut f, &a), 1002);
    }
    // The signed order contract, wallet and key must match the call.
    let mut c = good.clone();
    c[76..140].copy_from_slice(&address_bytes(order_of([0x0f; 32])));
    refused(&send(&mut f, &c), 1103);
    // Another module key is sent from its own wallet, not this one.
    let k = tdd1(0x12, ORIGINAL, true, 0);
    refused(&send(&mut f, &k), 1001);
    // The current W4 epoch and no outer order, as for TDA2.
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(ORIGINAL, 1),
            &body(0x11, &good, 0x11, None),
        ),
        1103,
    );
    let mut other = body(0x11, &good, 0x11, None);
    other["order"] = json!(ORDER);
    refused(
        &f.deploy_answer(wallet_address(&pk(0x11)), &reg(ORIGINAL, 0), &other),
        1002,
    );
}

#[test]
fn relays_repeat_only_the_refused_notification_for_the_current_module() {
    let mut f = fixture();
    let a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let before = f.state.clone();
    for (mode, record) in [("certify", false), ("record", true)] {
        let out = relay(&mut f, &a, mode);
        assert!(out.event_intents.is_empty(), "no Nitro event on relay");
        assert_eq!(out.outbound_intents.len(), 1, "no W6 on relay");
        let mut expected = delivered(&a, CURRENT);
        if record {
            expected["relay"] = "record".into();
        }
        assert_eq!(
            sent(&out, 0, "miner.order.daughter_delivered", store()),
            expected
        );
        callback_on(&out, 0, "miner.order.daughter_delivered");
    }
    for outcome in [0, 2] {
        let d = tdd1(0x11, ORIGINAL, outcome == 0, outcome);
        let out = relay(&mut f, &d, "dispose");
        assert!(out.event_intents.is_empty());
        assert_eq!(
            sent(
                &out,
                0,
                "miner.order.confirm_daughter_deletion",
                order_of(OPERATOR)
            ),
            deletion(&d, outcome == 0, outcome, CURRENT)
        );
    }
    assert_eq!(f.state, before);
    // Dispose: the original signature under the answer's key and the K1 order contract.
    let d = tdd1(0x11, ORIGINAL, true, 0);
    let dispose = |f: &mut Fixture, b: &Value| {
        f.deploy_answer(wallet_address(&pk(0x22)), &reg(CURRENT, 0), b)
    };
    refused(
        &dispose(&mut f, &body(0x22, &d, 0x22, Some("dispose"))),
        1103,
    );
    let mut c = d.clone();
    c[76..140].copy_from_slice(&address_bytes(order_of([0x0f; 32])));
    refused(
        &dispose(&mut f, &body(0x22, &c, 0x11, Some("dispose"))),
        1103,
    );
    let mut b = body(0x22, &d, 0x11, Some("dispose"));
    b["order"] = json!(ORDER);
    refused(&dispose(&mut f, &b), 1002);
    // The relay names the current key together with its mode.
    let mut b = body(0x22, &d, 0x11, Some("dispose"));
    b.as_object_mut().unwrap().remove("module_pubkey");
    refused(&dispose(&mut f, &b), 1002);
    // Wrong discriminants.
    refused(
        &relay(&mut f, &tdd1(0x11, ORIGINAL, true, 1), "dispose"),
        1002,
    );
    refused(
        &relay(&mut f, &tdd1(0x11, ORIGINAL, true, 0), "record"),
        1002,
    );
    // The original signature is checked under the key in the answer.
    let forged = f.deploy_answer(
        wallet_address(&pk(0x22)),
        &reg(CURRENT, 0),
        &body(0x22, &a, 0x22, Some("record")),
    );
    refused(&forged, 1103);
    // Only the current admitted module release in the current epoch.
    let other = |f: &mut Fixture, release, epoch| {
        f.deploy_answer(
            wallet_address(&pk(0x22)),
            &reg(release, epoch),
            &body(0x22, &a, 0x11, Some("certify")),
        )
    };
    refused(&other(&mut f, [0x99; 32], 0), 1103);
    refused(&other(&mut f, CURRENT, 1), 1103);
    let retire = json!({"release_id":hex::encode(CURRENT),"retire_at":NOW});
    assert_eq!(f.call(store(), "tee.retire", &retire).status_code, 0);
    refused(&other(&mut f, CURRENT, 0), 1103);
    let mut f = fixture();
    let mut i = inserted(0, true);
    i.order_contract = address_bytes(order_of([0x0f; 32])).try_into().unwrap();
    refused(
        &relay(&mut f, &tda2(0x11, ORIGINAL, 1, &i, true), "certify"),
        1103,
    );
    let mut b = body(0x22, &a, 0x11, Some("certify"));
    b.as_object_mut().unwrap().remove("relay");
    refused(
        &f.deploy_answer(wallet_address(&pk(0x22)), &reg(CURRENT, 0), &b),
        1002,
    );
    // The current module key's own wallet must send it.
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(CURRENT, 0),
            &body(0x22, &a, 0x11, Some("certify")),
        ),
        1001,
    );
}

#[test]
fn a_refused_daughter_notification_is_reported_without_a_state_change() {
    let f = fixture();
    let to = order_of(OPERATOR);
    for status in [0u32, 1007] {
        let frame = callback_frame(
            &f.state,
            to,
            "miner.order.confirm_daughter_deletion",
            status,
        );
        let out = invoke(&frame, false);
        assert_eq!(out.status_code, 0);
        assert_eq!(apply_state(&f.state, &out), f.state);
        if status == 0 {
            assert!(out.event_intents.is_empty());
        } else {
            event(
                &out,
                "tee.call.failed",
                vec![
                    ("cause_msg_hash", EventValue::Data(vec![0x77; 32])),
                    ("to", EventValue::Address(to)),
                    (
                        "method",
                        EventValue::U64(method("miner.order.confirm_daughter_deletion")),
                    ),
                    ("status", EventValue::U64(status.into())),
                ],
            );
        }
    }
}

/// `support::frame` for an AVM callback: flag 1 and the callback header
/// (cause hash, cause address = this contract, status) after the header.
fn callback_frame(state: &[u8], sender: AccountAddress, name: &str, status: u32) -> Vec<u8> {
    let plain = frame(state, sender, name, &[], NOW, false);
    let input = avm_contract_sdk::decode_message_input(&plain).unwrap();
    let dest = input.destination;
    // Locate the message inside the frame: its ABI length prefix precedes it.
    let wire_at = plain.len() - 8 - (176 + 4 + 16);
    let mut wire = plain[wire_at..wire_at + 176].to_vec();
    wire[1] = 1;
    wire.extend_from_slice(&[0x77; 32]);
    wire.extend_from_slice(&address_bytes(dest));
    wire.extend_from_slice(&status.to_le_bytes());
    wire.extend_from_slice(&plain[wire_at + 176..plain.len() - 8]);
    let mut out = plain[..wire_at - 4].to_vec();
    out.extend_from_slice(&(wire.len() as u32).to_le_bytes());
    out.extend_from_slice(&wire);
    out.extend_from_slice(&plain[plain.len() - 8..]);
    avm_contract_sdk::decode_message_input(&out).expect("canonical callback frame");
    out
}

/// The module's encoder vectors (`crates/tee-deploy`, technical section 22.6) are byte-equal
/// to these independently encoded records, which the V12 parser accepts above; the module's
/// test re-encodes each vector with its own encoder.
#[test]
fn the_module_encoder_vectors_are_the_records_this_parser_accepts() {
    let records = [
        (
            "tda2-mode0-success",
            tda2(0x11, ORIGINAL, 1, &inserted(0, true), true),
        ),
        (
            "tda2-mode0-failure",
            tda2(0x11, ORIGINAL, 1, &inserted(0, false), false),
        ),
        (
            "tda2-mode1-success",
            tda2(0x11, ORIGINAL, 1, &inserted(1, true), true),
        ),
        ("tdd1-delivered-0", tdd1(0x11, ORIGINAL, true, 0)),
        ("tdd1-undelivered-2", tdd1(0x11, ORIGINAL, false, 2)),
    ];
    let lines: Vec<String> = records
        .iter()
        .map(|(name, bytes)| format!("{name} {}", hex::encode(bytes)))
        .collect();
    let vectors = include_str!("../../../crates/tee-deploy/src/tests/daughter_vectors.txt");
    assert_eq!(vectors.lines().collect::<Vec<_>>(), lines);
    for (_, answer) in &records[..3] {
        assert_eq!(send(&mut fixture(), answer).status_code, 0);
    }
}

/// A signed answer is bound to the W4 epoch of its submission: once a critical Nitro change
/// raised `nitro_epoch`, the same answer under the old stamp is refused. The contract keeps
/// nothing (V12), so an unchanged resubmission in the same epoch repeats the same effects;
/// K3 and R7 own their idempotence.
#[test]
fn a_daughter_answer_from_an_expired_epoch_is_refused_and_a_replay_keeps_nothing() {
    let mut f = fixture();
    let a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let first = send(&mut f, &a);
    assert_eq!(first.status_code, 0);
    let again = send(&mut f, &a);
    assert_eq!(again.outbound_intents, first.outbound_intents);
    for stale in [1, u64::MAX] {
        refused(
            &f.deploy_answer(
                wallet_address(&pk(0x11)),
                &reg(ORIGINAL, stale),
                &body(0x11, &a, 0x11, None),
            ),
            1103,
        );
    }
    let d = tdd1(0x11, ORIGINAL, true, 0);
    refused(
        &f.deploy_answer(
            wallet_address(&pk(0x11)),
            &reg(ORIGINAL, 1),
            &body(0x11, &d, 0x11, None),
        ),
        1103,
    );
}
