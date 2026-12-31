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
/// Order contracts that are not the registered operator's: of another operator, and its own account
/// in another DApp.
fn foreign_orders() -> [[u8; 64]; 2] {
    let mut other_dapp = order_of(OPERATOR);
    other_dapp.dapp_id[0] ^= 1;
    [order_of([0x0f; 32]), other_dapp].map(|a| address_bytes(a).try_into().unwrap())
}
fn reg(release: [u8; 32], epoch: u64) -> Vec<u8> {
    let mut bytes = owner::stamp(OPERATOR, release, epoch);
    if release == CURRENT {
        bytes[72..104].copy_from_slice(&owner::current().id);
    }
    bytes
}
fn current_stamp(release: [u8; 32], epoch: u64) -> Vec<u8> {
    let mut stamp = reg(CURRENT, epoch);
    stamp[32..64].copy_from_slice(&release);
    stamp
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
    tda2_endpoint(seed, release, attempt, i, success, &[0xff; 66])
}
fn tda2_endpoint(
    seed: u8,
    release: [u8; 32],
    attempt: u32,
    i: &Inserted,
    success: bool,
    endpoint: &[u8],
) -> Vec<u8> {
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
        assert!(endpoint.len() <= 255);
        a.push(endpoint.len() as u8);
        a.extend_from_slice(endpoint);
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
/// Relay authentication covers the exact accepted receipt and mode.
fn historical(seed: u8, answer: &[u8], signer: u8, r: &str, id: [u8; 32]) -> Value {
    let mut b = body(seed, answer, signer, None);
    let mut ctx = Sha256::new();
    ctx.update(id);
    ctx.update([match r {
        "certify" => 0u8,
        "record" => 1,
        _ => 2,
    }]);
    ctx.update(Sha256::digest(answer));
    ctx.update(hex::decode(b["answer_sig"].as_str().unwrap()).unwrap());
    let digest = owner::current().signed_digest(
        tee_market_api::module_identity::RELAY,
        1,
        ctx.finalize().into(),
    );
    b["receipt_id"] = hex::encode(id).into();
    b["relay_sig"] = hex::encode(key(seed).sign(&digest).to_bytes()).into();
    b["relay"] = r.into();
    b
}
fn body(seed: u8, answer: &[u8], signer: u8, relay: Option<&str>) -> Value {
    if let Some(r) = relay {
        return historical(seed, answer, signer, r, owner::digest(answer));
    }
    json!({"answer":hex::encode(answer),"answer_sig":hex::encode(key(signer).sign(&owner::digest(answer)).to_bytes())})
}
/// A new answer from the module key 0x11 registered with `ORIGINAL`.
fn send(f: &mut Fixture, answer: &[u8]) -> MessageOutput {
    f.deploy_answer(
        module_address(),
        &reg(ORIGINAL, 0),
        &body(0x11, answer, 0x11, None),
    )
}
/// Puts the identity of `answer` into the one kept receipt, of `held`. The contract never keeps
/// such a receipt of a foreign order; with it only the order contract of the answer is wrong.
fn kept_as(f: &mut Fixture, held: &[u8], answer: &[u8]) {
    let old = owner::digest(held);
    let at = f.state.windows(32).position(|id| id == old).unwrap();
    f.state[at..at + 32].copy_from_slice(&owner::digest(answer));
}
/// A relay by the current module key 0x22 registered with `CURRENT`.
fn relay(f: &mut Fixture, answer: &[u8], mode: &str) -> MessageOutput {
    f.deploy_answer(
        common::avm(owner::current().address),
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
fn callback_on(output: &MessageOutput, i: usize, name: &str) -> u64 {
    let c = output
        .callback_intents
        .iter()
        .find(|c| c.outbound_index == i as u32)
        .unwrap();
    let (_, m) = common::daughter_ticket::decode(c.handler_method_id).unwrap();
    assert_eq!(m, method(name));
    let sent = output
        .event_intents
        .iter()
        .find(|e| e.event_name == "tee.call.sent")
        .unwrap();
    let fields = summary_fields(sent);
    let event_bytes = sent.event_name.len()
        + sent.topics.iter().map(Vec::len).sum::<usize>()
        + fields.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
    assert!(event_bytes <= common::MAX_EVENT_BYTES);
    assert_eq!(fields["ticket"], c.handler_method_id.to_le_bytes());
    assert_eq!(fields["method"], m.to_le_bytes());
    assert_eq!(
        fields["to"],
        address_bytes(output.outbound_intents[i].destination)
    );
    assert_eq!(fields["order"], ORDER.to_le_bytes());
    c.handler_method_id
}

/// V12 retains pending receipts alongside the notification sequence.
fn sequence(state: &[u8]) -> u64 {
    if &state[36..40] == b"TVS7" {
        u64::from_le_bytes(
            state[ADMISSION_COUNT_OFFSET..ADMISSION_COUNT_OFFSET + 8]
                .try_into()
                .unwrap(),
        )
    } else {
        assert_eq!(&state[36..40], b"TVS3");
        0
    }
}
// Normalize the sequence and the V2 receipt section only. The remaining
// partitions must still be byte-exact, including all registrations.
fn without_sequence(state: &[u8]) -> Vec<u8> {
    let mut old = state.to_vec();
    if &old[36..40] == b"TVS7" {
        old[36..40].copy_from_slice(b"TVS3");
        let count = ADMISSION_COUNT_OFFSET + 8;
        let pending = u32::from_le_bytes(old[count..count + 4].try_into().unwrap()) as usize;
        old.drain(
            ADMISSION_COUNT_OFFSET..count + 4 + pending * (32 + 32 + 8 + 32 + 32 + 8 + 8 + 1),
        );
        let len = (old.len() - 4) as u32;
        old[..4].copy_from_slice(&len.to_le_bytes());
    }
    old
}
fn check_sequence(before: &[u8], after: &[u8], delta: u64) {
    assert_eq!(sequence(after), sequence(before) + delta);
    if delta == 0 {
        assert_eq!(before, after);
    }
    assert_eq!(without_sequence(before), without_sequence(after));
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
        "receipt_id":hex::encode(owner::digest(answer)),"submitting_release_id":hex::encode(submitting)})
}
fn deletion(answer: &[u8], delivered: bool, outcome: u8, submitting: [u8; 32]) -> Value {
    let h = |b: u8| hex::encode(if delivered { [b; 32] } else { [0; 32] });
    json!({"order":ORDER,"wallet":hex::encode(address_bytes(WALLET)),"provider":3,
        "release_id":hex::encode(DAUGHTER),"delivery_answer_sha256":h(0x0a),"machine_id_sha256":h(0x0b),
        "image_id_sha256":h(0x0c),"answer_sha256":hex::encode(Sha256::digest(answer)),"outcome":outcome,
        "module_release_id":hex::encode(ORIGINAL),"module_generation":2,
        "receipt_id":hex::encode(owner::digest(answer)),"submitting_release_id":hex::encode(submitting)})
}

#[test]
fn a_mode_0_success_summarises_updates_w6_and_notifies_k3() {
    let mut f = fixture();
    let answer = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let before = f.state.clone();
    let out = send(&mut f, &answer);
    assert_eq!(
        names(&out)
            .into_iter()
            .filter(|n| *n != "deploy.answer_v2")
            .collect::<Vec<_>>(),
        ["deploy.result", "tee.call.sent"],
        "no deploy.success for TDA2"
    );
    signed_answer_parts(&out, &body(0x11, &answer, 0x11, None), 2);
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
        json!({"module_wallet":owner::identity(),"order":ORDER,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pk(0x11)),"answer":b["answer"],"answer_sig":b["answer_sig"],
            "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
    );
    assert_eq!(
        sent(&out, 1, "miner.order.daughter_delivered", store()),
        delivered(&answer, ORIGINAL)
    );
    assert_eq!(out.callback_intents.len(), 1);
    callback_on(&out, 1, "miner.order.daughter_delivered");
    check_sequence(&before, &f.state, 1);
    let sent = out
        .event_intents
        .iter()
        .find(|e| e.event_name == "tee.call.sent")
        .unwrap();
    assert_eq!(
        summary_fields(sent)["answer_sha256"],
        Sha256::digest(&answer).to_vec()
    );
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
    assert_eq!(
        names(&out)
            .into_iter()
            .filter(|n| *n != "deploy.answer_v2")
            .collect::<Vec<_>>(),
        ["deploy.result"]
    );
    signed_answer_parts(&out, &body(0x11, &answer, 0x11, None), 1);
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
    signed_answer_parts(&out, &body(0x11, &answer, 0x11, None), 1);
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
        json!({"module_wallet":owner::identity(),"order":ORDER,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pk(0x11)),"answer":b["answer"],"answer_sig":b["answer_sig"],
            "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
    );
    assert!(out.callback_intents.is_empty());
    // The historical five-field input predates daughter answers.
    let mut historical = b.clone();
    historical["order"] = ORDER.into();
    historical["wallet"] = support::address(WALLET);
    historical["module_pubkey"] = hex::encode(pk(0x11)).into();
    let refused_out = f.deploy_answer(module_address(), &reg(ORIGINAL, 0), &historical);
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
    for answer in cases {
        refused(&send(&mut f, &answer), 1002);
    }
    // Relay on a TDA1 answer, an unknown relay and dispose on a TDA2.
    let mut tda1 = tda2(0x11, ORIGINAL, 1, &good, true);
    tda1.drain(144..144 + 171);
    tda1[..4].copy_from_slice(b"TDA1");
    assert_eq!(send(&mut f, &a).status_code, 0);
    let with_receipt = |f: &mut Fixture, answer: &[u8], mode: &str| {
        f.deploy_answer(
            common::avm(owner::current().address),
            &reg(CURRENT, 0),
            &historical(0x22, answer, 0x11, mode, owner::digest(&a)),
        )
    };
    for (answer, mode) in [(&tda1, "certify"), (&a, "other"), (&a, "dispose")] {
        refused(&with_receipt(&mut f, answer, mode), 1002);
    }
    refused(
        &with_receipt(
            &mut f,
            &tda2(0x11, ORIGINAL, 1, &inserted(1, true), true),
            "certify",
        ),
        1002,
    );
    refused(
        &with_receipt(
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
        &f.deploy_answer(module_address(), &owner::stamp(OPERATOR, CURRENT, 0), &b),
        1103,
    );
    refused(
        &f.deploy_answer(module_address(), &reg(ORIGINAL, 1), &b),
        1103,
    );
    refused(
        &f.deploy_answer(
            module_address(),
            &reg(ORIGINAL, 0),
            &body(0x11, &a, 0x12, None),
        ),
        1103,
    );
    // The signed order contract is not the registered operator's.
    for order_contract in foreign_orders() {
        let i = Inserted {
            order_contract,
            ..inserted(0, true)
        };
        refused(&send(&mut f, &tda2(0x11, ORIGINAL, 1, &i, true)), 1103);
        let mut d = tdd1(0x11, ORIGINAL, true, 0);
        d[76..140].copy_from_slice(&order_contract);
        refused(&send(&mut f, &d), 1103);
    }
    // No duplicate outer order, wallet or key.
    for (k, v) in [("order", json!(ORDER)), ("wallet", address(WALLET))] {
        let mut other = b.clone();
        other[k] = v;
        refused(
            &f.deploy_answer(module_address(), &reg(ORIGINAL, 0), &other),
            1002,
        );
    }
    let d = tdd1(0x11, ORIGINAL, true, 0);
    refused(
        &f.deploy_answer(
            module_address(),
            &owner::stamp(OPERATOR, CURRENT, 0),
            &body(0x11, &d, 0x11, None),
        ),
        1103,
    );
    refused(
        &f.deploy_answer(
            module_address(),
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
        signed_answer_parts(
            &out,
            &body(0x11, &a, 0x11, None),
            if outcome == 1 { 1 } else { 2 },
        );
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
        check_sequence(&before, &f.state, u64::from(outcome != 1));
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
    // A key that is not the current one of the Wallet, with its own valid signature.
    let k = tdd1(0x12, ORIGINAL, true, 0);
    refused(
        &f.deploy_answer(
            module_address(),
            &reg(ORIGINAL, 0),
            &body(0x12, &k, 0x12, None),
        ),
        1103,
    );
    // The current W4 epoch and no outer order, as for TDA2.
    refused(
        &f.deploy_answer(
            module_address(),
            &reg(ORIGINAL, 1),
            &body(0x11, &good, 0x11, None),
        ),
        1103,
    );
    let mut other = body(0x11, &good, 0x11, None);
    other["order"] = json!(ORDER);
    refused(
        &f.deploy_answer(module_address(), &reg(ORIGINAL, 0), &other),
        1002,
    );
}

#[test]
fn relays_repeat_only_the_refused_notification_for_the_current_module() {
    let mut f = fixture();
    let a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    assert_eq!(send(&mut f, &a).status_code, 0);
    for outcome in [0, 2] {
        assert_eq!(
            send(&mut f, &tdd1(0x11, ORIGINAL, outcome == 0, outcome)).status_code,
            0
        );
    }
    let before = f.state.clone();
    for (mode, record) in [("certify", false), ("record", true)] {
        let out = relay(&mut f, &a, mode);
        assert_eq!(
            names(&out),
            ["tee.call.sent"],
            "only the native correlation event on relay"
        );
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
        assert_eq!(names(&out), ["tee.call.sent"]);
        assert_eq!(out.outbound_intents.len(), 1, "only the R7 notification");
        assert_eq!(out.callback_intents.len(), 1);
        assert_eq!(
            sent(
                &out,
                0,
                "miner.order.confirm_daughter_deletion",
                order_of(OPERATOR)
            ),
            deletion(&d, outcome == 0, outcome, CURRENT)
        );
        callback_on(&out, 0, "miner.order.confirm_daughter_deletion");
    }
    check_sequence(&before, &f.state, 4);
    // Relay must preserve every byte of the pending receipt section.
    assert_eq!(
        &before[ADMISSION_COUNT_OFFSET + 8..],
        &f.state[ADMISSION_COUNT_OFFSET + 8..]
    );
    // Dispose: the original signature under the answer's key and the K1 order contract.
    let d = tdd1(0x11, ORIGINAL, true, 0);
    let dispose = |f: &mut Fixture, b: &Value| {
        f.deploy_answer(common::avm(owner::current().address), &reg(CURRENT, 0), b)
    };
    refused(
        &dispose(&mut f, &body(0x22, &d, 0x22, Some("dispose"))),
        1103,
    );
    for order_contract in foreign_orders() {
        let mut c = d.clone();
        c[76..140].copy_from_slice(&order_contract);
        refused(
            &dispose(
                &mut f,
                &historical(0x22, &c, 0x11, "dispose", owner::digest(&d)),
            ),
            1103,
        );
        let mut kept = fixture();
        assert_eq!(send(&mut kept, &d).status_code, 0);
        kept_as(&mut kept, &d, &c);
        refused(&relay(&mut kept, &c, "dispose"), 1103);
    }
    let mut b = body(0x22, &d, 0x11, Some("dispose"));
    b["order"] = json!(ORDER);
    refused(&dispose(&mut f, &b), 1002);
    // The relay must carry a signature by the current key.
    let mut b = body(0x22, &d, 0x11, Some("dispose"));
    b.as_object_mut().unwrap().remove("relay_sig");
    refused(&dispose(&mut f, &b), 1002);
    // The signature of another relay by the same key.
    let mut b = body(0x22, &d, 0x11, Some("dispose"));
    b["relay_sig"] = body(0x22, &a, 0x11, Some("record"))["relay_sig"].clone();
    refused(&dispose(&mut f, &b), 1103);
    // Wrong discriminants.
    refused(
        &dispose(
            &mut f,
            &historical(
                0x22,
                &tdd1(0x11, ORIGINAL, true, 1),
                0x11,
                "dispose",
                owner::digest(&d),
            ),
        ),
        1002,
    );
    refused(
        &relay(&mut f, &tdd1(0x11, ORIGINAL, true, 0), "record"),
        1002,
    );
    // The original signature is checked under the key in the answer.
    let forged = f.deploy_answer(
        common::avm(owner::current().address),
        &reg(CURRENT, 0),
        &body(0x22, &a, 0x22, Some("record")),
    );
    refused(&forged, 1103);
    // Only the current admitted module release in the current epoch; a miner release is none.
    let other = |f: &mut Fixture, release, epoch| {
        for (answer, mode) in [(&a, "certify"), (&a, "record"), (&d, "dispose")] {
            let output = f.deploy_answer(
                common::avm(owner::current().address),
                &current_stamp(release, epoch),
                &body(0x22, answer, 0x11, Some(mode)),
            );
            refused(&output, 1103);
        }
    };
    let miner = [0xa3; 32];
    let admit = json!({"release_id":hex::encode(miner),"measurements":{"pcr0":[]},"csp_ids":[],"module":false});
    assert_eq!(f.call(store(), "tee.admit", &admit).status_code, 0);
    for release in [[0x99; 32], miner] {
        other(&mut f, release, 0);
    }
    other(&mut f, CURRENT, 1);
    let retire = json!({"release_id":hex::encode(CURRENT),"retire_at":NOW});
    assert_eq!(f.call(store(), "tee.retire", &retire).status_code, 0);
    other(&mut f, CURRENT, 0);
    let mut f = fixture();
    // An answer that the contract did not accept has no receipt; the receipt of one answer relays
    // no other answer of the same order.
    refused(&relay(&mut f, &a, "certify"), 1103);
    assert_eq!(send(&mut f, &a).status_code, 0);
    let second = tda2(0x11, ORIGINAL, 2, &inserted(0, true), true);
    let second = historical(0x22, &second, 0x11, "certify", owner::digest(&a));
    refused(&dispose(&mut f, &second), 1103);
    for order_contract in foreign_orders() {
        let i = Inserted {
            order_contract,
            ..inserted(0, true)
        };
        let foreign = tda2(0x11, ORIGINAL, 1, &i, true);
        for mode in ["certify", "record"] {
            let mut kept = fixture();
            assert_eq!(send(&mut kept, &a).status_code, 0);
            kept_as(&mut kept, &a, &foreign);
            refused(&relay(&mut kept, &foreign, mode), 1103);
            // The receipt of another answer.
            refused(
                &f.deploy_answer(
                    common::avm(owner::current().address),
                    &reg(CURRENT, 0),
                    &historical(0x22, &foreign, 0x11, mode, owner::digest(&a)),
                ),
                1103,
            );
        }
    }
    let mut old = body(0x11, &a, 0x11, None);
    old["relay"] = json!("certify");
    old["module_pubkey"] = json!(hex::encode(pk(0x22)));
    refused(
        &f.deploy_answer(
            common::avm(owner::current().address),
            &reg(CURRENT, 0),
            &old,
        ),
        1002,
    );
    let mut b = body(0x22, &a, 0x11, Some("certify"));
    b.as_object_mut().unwrap().remove("relay");
    refused(
        &f.deploy_answer(common::avm(owner::current().address), &reg(CURRENT, 0), &b),
        1002,
    );
    // The current module key's own wallet must send it.
    refused(
        &f.deploy_answer(
            module_address(),
            &reg(CURRENT, 0),
            &body(0x22, &a, 0x11, Some("certify")),
        ),
        1001,
    );
}

/// K1: a contract compares whole addresses. Every answer and every relay comes from the wallet of its
/// module key in the wallet's own DApp: not from the account in another DApp, another account of the
/// DApp or an external message under the account as its key.
#[test]
fn every_answer_and_relay_comes_from_the_whole_wallet_of_its_module_key() {
    let mut f = fixture();
    let delivery = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let disposal = tdd1(0x11, ORIGINAL, true, 0);
    for (seed, release, answer, mode) in [
        (0x11, ORIGINAL, &delivery, None),
        (0x22, CURRENT, &delivery, Some("certify")),
        (0x22, CURRENT, &delivery, Some("record")),
        (0x11, ORIGINAL, &disposal, None),
        (0x22, CURRENT, &disposal, Some("dispose")),
    ] {
        let own = if mode.is_some() {
            common::avm(owner::current().address)
        } else {
            module_address()
        };
        let (registration, call) = (reg(release, 0), body(seed, answer, 0x11, mode));
        for stranger in lookalikes(own) {
            refused(&f.deploy_answer(stranger, &registration, &call), 1001);
        }
        refuses_external_answer(&f, own, &registration, &call);
        let taken = f.deploy_answer(own, &registration, &call);
        assert_eq!(taken.status_code, 0, "{mode:?}");
    }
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
            &[],
        );
        let out = invoke(&frame, false);
        assert_eq!(out.status_code, 0);
        assert_eq!(apply_state(&f.state, &out), f.state);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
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
                    ("ticket", EventValue::U64(0)),
                ],
            );
        }
    }
}

/// The module's encoder vectors (`crates/tee-deploy`, technical section 22.6) are byte-equal
/// to these independently encoded records, which the V12 parser accepts above; the module's
/// test re-encodes each vector with its own encoder.
#[test]
fn the_module_encoder_vectors_are_the_records_this_parser_accepts() {
    let records = [
        (
            "tda2-mode0-success",
            tda2_endpoint(0x11, ORIGINAL, 1, &inserted(0, true), true, b"8.8.8.8"),
        ),
        (
            "tda2-mode0-failure",
            tda2(0x11, ORIGINAL, 1, &inserted(0, false), false),
        ),
        (
            "tda2-mode1-success",
            tda2_endpoint(0x11, ORIGINAL, 1, &inserted(1, true), true, b"8.8.8.8"),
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
    let accepted = f.state.clone();
    let again = send(&mut f, &a);
    assert_eq!(again.outbound_intents, first.outbound_intents);
    assert_eq!(
        &accepted[ADMISSION_COUNT_OFFSET + 8..],
        &f.state[ADMISSION_COUNT_OFFSET + 8..]
    );
    for stale in [1, u64::MAX] {
        refused(
            &f.deploy_answer(
                module_address(),
                &reg(ORIGINAL, stale),
                &body(0x11, &a, 0x11, None),
            ),
            1103,
        );
    }
    let d = tdd1(0x11, ORIGINAL, true, 0);
    refused(
        &f.deploy_answer(
            module_address(),
            &reg(ORIGINAL, 1),
            &body(0x11, &d, 0x11, None),
        ),
        1103,
    );
}

fn ticket_vector(name: &str, raw: &[u8], output: &MessageOutput) {
    let Ok(path) = std::env::var("MARKET_NITRO_TICKET_VECTORS") else {
        return;
    };
    use std::io::Write;
    let row = json!({"name":name,"entrypoint":"process_message","input":hex::encode(raw),"output":hex::encode(avm_contract_sdk::encode_message_output(output).unwrap()),"vm_status":0,"fuel_budget":1_000_000_000u64,"output_cap":1_048_576,"direct":true,"memory_payment":{"reserve_shells":"1000","route":"paid","remainder":"burn"}});
    writeln!(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap(),
        "{row}"
    )
    .unwrap();
}

#[test]
fn exact_tickets_distinguish_operators_repeated_answers_and_reverse_callback_order() {
    let mut f = fixture();
    let a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    let raw = owner::answer_frame(
        &f.state,
        module_address(),
        &[
            reg(ORIGINAL, 0),
            abi(&json_bytes(&body(0x11, &a, 0x11, None)).unwrap()),
        ]
        .concat(),
        NOW,
        PAID,
    );
    let first = send(&mut f, &a);
    ticket_vector("nitro-ticket-fresh", &raw, &first);
    let first_ticket = callback_on(&first, 1, "miner.order.daughter_delivered");
    let other_operator = [0x0f; 32];
    let mut i = inserted(0, true);
    i.order_contract = address_bytes(order_of(other_operator)).try_into().unwrap();
    let b = tda2(0x11, ORIGINAL, 1, &i, true);
    let registration = owner::stamp(other_operator, ORIGINAL, 0);
    let other_wallet = owner::for_operator(other_operator);
    let other_sender = common::avm(other_wallet.address);
    let mut second_body = body(0x11, &b, 0x11, None);
    let signed = other_wallet.signed_digest(
        tee_market_api::module_identity::ANSWER,
        1,
        Sha256::digest(&b).into(),
    );
    second_body["answer_sig"] = json!(hex::encode(key(0x11).sign(&signed).to_bytes()));
    let raw = owner::answer_frame(
        &f.state,
        other_sender,
        &[
            registration.clone(),
            abi(&json_bytes(&second_body).unwrap()),
        ]
        .concat(),
        NOW,
        PAID,
    );
    let second = f.deploy_answer(other_sender, &registration, &second_body);
    assert_eq!(second.status_code, 0);
    ticket_vector("nitro-ticket-second-operator", &raw, &second);
    let second_ticket = callback_on(&second, 1, "miner.order.daughter_delivered");
    let raw = owner::answer_frame(
        &f.state,
        common::avm(owner::current().address),
        &[
            reg(CURRENT, 0),
            abi(&json_bytes(&body(0x22, &a, 0x11, Some("certify"))).unwrap()),
        ]
        .concat(),
        NOW,
        PAID,
    );
    let third = relay(&mut f, &a, "certify");
    ticket_vector("nitro-ticket-relay", &raw, &third);
    let third_ticket = callback_on(&third, 0, "miner.order.daughter_delivered");
    assert_eq!(sequence(&f.state), 3);
    assert_ne!(first_ticket, second_ticket);
    assert_ne!(third_ticket, first_ticket);
    for (out, digest) in [
        (&first, Sha256::digest(&a)),
        (&second, Sha256::digest(&b)),
        (&third, Sha256::digest(&a)),
    ] {
        let sent = out
            .event_intents
            .iter()
            .find(|e| e.event_name == "tee.call.sent")
            .unwrap();
        assert_eq!(summary_fields(sent)["answer_sha256"], digest.to_vec());
    }
    let state = f.state.clone();
    for ticket in [third_ticket, first_ticket, second_ticket] {
        let raw = callback_frame_handler(&state, store(), ticket, 1007, &[]);
        let failure = invoke(&raw, false);
        ticket_vector(&format!("nitro-ticket-failure-{ticket}"), &raw, &failure);
        assert_eq!(failure.status_code, 0);
        assert_eq!(apply_state(&state, &failure), state);
        let fields = summary_fields(&failure.event_intents[0]);
        assert_eq!(fields["ticket"], ticket.to_le_bytes());
        assert_eq!(
            fields["method"],
            method("miner.order.daughter_delivered").to_le_bytes()
        );
        let raw = callback_frame_handler(&state, store(), ticket, 0, &[]);
        let success = invoke(&raw, false);
        ticket_vector(&format!("nitro-ticket-success-{ticket}"), &raw, &success);
        assert!(success.event_intents.is_empty());
        assert_eq!(apply_state(&state, &success), state);
    }
    let wrong = invoke(
        &callback_frame_handler(&state, OTHER, first_ticket, 1007, &[]),
        false,
    );
    refused(&wrong, 1001);
    let unknown =
        common::daughter_ticket::handler(4, method("miner.order.daughter_delivered")).unwrap();
    refused(
        &invoke(
            &callback_frame_handler(&state, store(), unknown, 1007, &[]),
            false,
        ),
        1001,
    );
    // Existing native callback remains decodable; it intentionally has no ticket.
    let old = invoke(
        &callback_frame_handler(
            &state,
            store(),
            method("miner.order.daughter_delivered"),
            1007,
            &[],
        ),
        false,
    );
    assert_eq!(
        summary_fields(&old.event_intents[0])["ticket"],
        0u64.to_le_bytes()
    );
    // A normal subsequent execution retains the sequence and state bytes.
    let next = f.call(
        OWNER,
        "tee.set_times",
        &json!({"challenge_s": 600, "registration_s": 86400}),
    );
    assert_eq!(next.status_code, 0);
    assert_eq!(f.state, state);
    let upgrade = [b"ACUG".as_slice(), &[0x71; 32], &[0x72; 32], &[0; 4]].concat();
    let mut frame = frame(&state, OWNER, "", &upgrade, NOW, false);
    let wire_offset = 290 + state.len();
    frame[wire_offset + 8..wire_offset + 16]
        .copy_from_slice(&avm_contract_sdk::CODE_UPGRADE_METHOD_ID.to_le_bytes());
    let upgraded = invoke(&frame, false);
    ticket_vector("nitro-ticket-upgrade", &frame, &upgraded);
    assert!(upgraded.code_upgrade_intent.is_some());
    assert_eq!(apply_state(&state, &upgraded), state);
    f.state[ADMISSION_COUNT_OFFSET..ADMISSION_COUNT_OFFSET + 8]
        .copy_from_slice(&common::daughter_ticket::MAX_SEQUENCE.to_le_bytes());
    let max = f.state.clone();
    refused(&send(&mut f, &a), 1004);
    assert_eq!(f.state, max);
}

#[test]
fn exact_ticket_at_g6_large_patch_state_and_maximum_body() {
    let mut f = fixture();
    f.patch = true;
    let mut one = Fixture {
        state: f.state.clone(),
        now: f.now,
        patch: true,
    };
    add_admissions(&mut one, 1);
    let bytes = one.state.len() - f.state.len();
    // Same G6 admission and challenge fixture bounds as state_limits, keeping
    // room for the eight-byte first notification sequence.
    let count = (262_144 - f.state.len()) / bytes;
    add_admissions(&mut f, count);
    let callers: Vec<_> = (0..((262_144 - 4) / CHALLENGE_BYTES) as u64)
        .map(challenge_caller)
        .collect();
    append_challenge_fixture(&mut f, &callers);
    let mut a = tda2(0x11, ORIGINAL, 1, &inserted(0, true), true);
    assert_eq!(a[315], 0);
    let failures = (0..16)
        .flat_map(|i| [vec![i % 2, 255], vec![b'a' + i; 255]].concat())
        .collect::<Vec<_>>();
    a[315] = 16;
    a.splice(316..316, failures);
    let value = body(0x11, &a, 0x11, None);
    let mut payload = json_bytes(&value).unwrap();
    payload.resize(65_536 - 112 - 4, b' ');
    let payload = [reg(ORIGINAL, 0), abi(&payload)].concat();
    let before = f.state.clone();
    let mut raw = owner::answer_frame(&before, module_address(), &payload, NOW, PAID);
    raw[252] = 1;
    let output = f.raw(module_address(), "tee.deploy_answer_v2", &payload);
    assert_eq!(output.status_code, 0);
    callback_on(&output, 1, "miner.order.daughter_delivered");
    check_sequence(&before, &f.state, 1);
    assert_eq!(f.state.len(), before.len() + 8 + 4 + 153);
    ticket_vector("nitro-ticket-g6-patch-maxbody", &raw, &output);
}
