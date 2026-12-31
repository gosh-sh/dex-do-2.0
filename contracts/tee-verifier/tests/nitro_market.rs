#![cfg(feature = "nitro")]
//! Independently encoded TDC1/TDA1 vectors and checked message/event delivery.
mod support;
use avm_contract_sdk::EventValue;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::*;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32])
}
fn pubkey() -> [u8; 32] {
    key().verifying_key().to_bytes()
}
fn ready() -> (Fixture, Value) {
    let mut f = Fixture::new();
    let (sample, _) = verified_module(&mut f, 0, true);
    (f, sample)
}
/// The `hw_identity` of the success answers' DeployCert.
const HARDWARE: [u8; 32] = [0x56; 32];
fn cert(release: &str, hw: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut p = b"TDC1".to_vec();
    p.extend_from_slice(&pubkey());
    p.extend_from_slice(&hex::decode(release).unwrap());
    let mut provider = [0u8; 16];
    provider[..5].copy_from_slice(b"dummy");
    p.extend_from_slice(&provider);
    p.extend_from_slice(&Sha256::digest(b"machine"));
    p.extend_from_slice(&hw);
    p.extend_from_slice(&(NOW as u64).to_be_bytes());
    assert_eq!(p.len(), 156);
    let sig = key().sign(&Sha256::digest(&p)).to_bytes().to_vec();
    (p, sig)
}
fn prefix(sample: &Value, order: u64, attempt: u32, deletions: usize) -> Vec<u8> {
    let mut a = b"TDA1".to_vec();
    a.extend_from_slice(&pubkey());
    a.extend_from_slice(&hex::decode(sample["admit"]["release_id"].as_str().unwrap()).unwrap());
    a.extend_from_slice(&address_bytes(WALLET));
    a.extend_from_slice(&order.to_be_bytes());
    a.extend_from_slice(&attempt.to_be_bytes());
    a.push(deletions as u8);
    for i in 0..deletions {
        let id = format!("failed-{i:02}");
        a.push((i % 2) as u8);
        a.push(id.len() as u8);
        a.extend_from_slice(id.as_bytes());
    }
    a
}
fn text(a: &mut Vec<u8>, s: &str) {
    assert!(s.len() <= 255);
    a.push(s.len() as u8);
    a.extend_from_slice(s.as_bytes());
}
fn success(sample: &Value, endpoint: &str, deletions: usize, id_len: usize) -> Vec<u8> {
    success_bytes(sample, endpoint.as_bytes(), deletions, id_len)
}
fn success_bytes(sample: &Value, endpoint: &[u8], deletions: usize, id_len: usize) -> Vec<u8> {
    let mut a = prefix(sample, 7, 1, deletions);
    a.push(0);
    let (p, s) = cert(sample["admit"]["release_id"].as_str().unwrap(), HARDWARE);
    a.extend_from_slice(&p);
    a.extend_from_slice(&s);
    text(&mut a, &"m".repeat(id_len));
    assert!(endpoint.len() <= 255);
    a.push(endpoint.len() as u8);
    a.extend_from_slice(endpoint);
    text(&mut a, &"i".repeat(id_len));
    a
}
fn failure(sample: &Value, step: u8, machine: &str, image: &str, deletions: usize) -> Vec<u8> {
    let mut a = prefix(sample, 7, 1, deletions);
    a.push(1);
    let mut code = [0; 32];
    code[..9].copy_from_slice(b"restarted");
    a.extend_from_slice(&code);
    a.push(step);
    text(&mut a, machine);
    text(&mut a, image);
    a
}
fn call(answer: &[u8]) -> Value {
    json!({"answer":hex::encode(answer),
    "answer_sig":hex::encode(key().sign(&owner::digest(answer)).to_bytes())})
}
fn summary(
    output: &avm_contract_sdk::MessageOutput,
    answer: &[u8],
    kind: u64,
    step: u64,
    machine: &[u8],
    image: &[u8],
) {
    let mut code = vec![0; 32];
    if kind == 1 {
        code[..9].copy_from_slice(b"restarted");
    }
    let fields = vec![
        ("order", EventValue::U64(7)),
        ("wallet", EventValue::Data(address_bytes(WALLET))),
        ("operator", EventValue::Data(OPERATOR.to_vec())),
        ("attempt", EventValue::U64(1)),
        ("kind", EventValue::U64(kind)),
        ("step", EventValue::U64(step)),
        ("code", EventValue::Data(code)),
        (
            "machine_id_sha256",
            EventValue::Data(Sha256::digest(machine).to_vec()),
        ),
        (
            "image_id_sha256",
            EventValue::Data(Sha256::digest(image).to_vec()),
        ),
        (
            "answer_sha256",
            EventValue::Data(Sha256::digest(answer).to_vec()),
        ),
        ("failed_ids", EventValue::Data(failed_ids(16))),
    ];
    let e = output
        .event_intents
        .iter()
        .find(|e| e.event_name == "deploy.result")
        .unwrap();
    // The AVM aggregate of M §3.1 (topic, event name, field names and values) at its V10 bound.
    let aggregate = e.topics.iter().map(Vec::len).sum::<usize>()
        + e.event_name.len()
        + fields
            .iter()
            .map(|(name, value)| name.len() + value_len(value))
            .sum::<usize>();
    assert_eq!(aggregate, 490);
    assert!(aggregate <= 500);
    event(output, "deploy.result", fields);
}
fn value_len(value: &EventValue) -> usize {
    match value {
        EventValue::U64(_) => 8,
        EventValue::Data(bytes) => bytes.len(),
        other => panic!("unexpected event value {other:?}"),
    }
}
/// The independent reference of the `prefix` deletion failures `failed-NN`,
/// kind `machine` for even and `image` for odd entries.
fn failed_ids(deletions: usize) -> Vec<u8> {
    (0..deletions)
        .flat_map(|i| {
            let kind = if i % 2 == 0 { "machine" } else { "image" };
            Sha256::digest(format!("{kind}\0failed-{i:02}"))[..4].to_vec()
        })
        .collect()
}

#[test]
fn v12_success_forwards_exact_answer_and_emits_only_the_opaque_endpoint() {
    let (mut f, sample) = ready();
    for endpoint in ["8.8.8.8", "2606:4700:4700::1111"] {
        let answer = success(&sample, endpoint, 16, 255);
        let body = call(&answer);
        let before = f.state.clone();
        let output = f.deploy_answer(module_address(), &registration(&sample, 0), &body);
        summary(&output, &answer, 0, 4, &vec![b'm'; 255], &vec![b'i'; 255]);
        let forwarded = routed(&output, "deploy.order.success", WALLET);
        assert_eq!(
            forwarded,
            json!({"module_wallet":owner::identity(),"order":7,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pubkey()),"answer":body["answer"],"answer_sig":body["answer_sig"],
                "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
        );
        event(
            &output,
            "deploy.success",
            vec![
                ("order", EventValue::U64(7)),
                ("wallet", EventValue::Data(address_bytes(WALLET))),
                ("operator", EventValue::Data(OPERATOR.to_vec())),
                ("address", EventValue::Data(endpoint.as_bytes().to_vec())),
            ],
        );
        assert!(64 + 14 + 26 + 8 + 64 + 32 + endpoint.len() <= 463);
        assert_eq!(f.state, before, "V12 keeps no answer state");
        let replay = f.deploy_answer(module_address(), &registration(&sample, 0), &body);
        summary(&replay, &answer, 0, 4, &vec![b'm'; 255], &vec![b'i'; 255]);
    }
}

#[test]
fn v12_failure_steps_empty_id_hashes_long_ids_and_deletion_bound() {
    let (mut f, sample) = ready();
    for step in 0..=5 {
        let (machine, image) = if step == 0 {
            (String::new(), String::new())
        } else {
            ("m".repeat(255), "i".repeat(255))
        };
        let answer = failure(&sample, step, &machine, &image, 16);
        let body = call(&answer);
        let output = f.deploy_answer(module_address(), &registration(&sample, 0), &body);
        summary(
            &output,
            &answer,
            1,
            step.into(),
            machine.as_bytes(),
            image.as_bytes(),
        );
        signed_answer_parts(&output, &body, 1);
        let sent = routed(&output, "deploy.order.failure", WALLET);
        assert_eq!(
            sent,
            json!({"module_wallet":owner::identity(),"order":7,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pubkey()),"answer":body["answer"],"answer_sig":body["answer_sig"]})
        );
    }
}

#[test]
fn v12_another_sender_than_the_wallet_of_the_module_key_is_unauthorized() {
    let (mut f, sample) = ready();
    let body = call(&failure(&sample, 0, "", "", 0));
    refused(
        &f.deploy_answer(WALLET, &registration(&sample, 0), &body),
        1001,
    );
    // K1: the wallet lives in its own DApp; the same account id in the GOSH DApp is another sender.
    let own = module_address();
    assert_eq!(own.dapp_id, own.account_id);
    let gosh_dapp = avm_contract_sdk::AccountAddress {
        dapp_id: DAPP,
        account_id: own.account_id,
    };
    refused(
        &f.deploy_answer(gosh_dapp, &registration(&sample, 0), &body),
        1001,
    );
    let stamp = registration(&sample, 0);
    for stranger in lookalikes(own) {
        refused(&f.deploy_answer(stranger, &stamp, &body), 1001);
    }
    refuses_external_answer(&f, own, &stamp, &body);
    assert_eq!(f.deploy_answer(own, &stamp, &body).status_code, 0);
}

fn recheck(answer: &mut [u8]) -> Value {
    answer[132..140].copy_from_slice(&0u64.to_be_bytes());
    call(answer)
}

#[test]
fn v12_recheck_answer_with_order_zero_is_checked_and_sent_like_any_success_answer() {
    let (mut f, sample) = ready();
    let own = module_address();
    let mut answer = success_bytes(&sample, &[0xff; 66], 0, 8);
    let body = recheck(&mut answer);
    let before = f.state.clone();
    let output = f.deploy_answer(own, &registration(&sample, 0), &body);
    assert_eq!(output.status_code, 0);
    assert_eq!(
        routed(&output, "deploy.order.success", WALLET),
        json!({"module_wallet":owner::identity(),"order":0,"operator":hex::encode(OPERATOR),"module_pubkey":hex::encode(pubkey()),"answer":body["answer"],"answer_sig":body["answer_sig"],
            "hw_identity":hex::encode(HARDWARE),"nitro_epoch":0})
    );
    signed_answer_parts(&output, &body, 2);
    event(
        &output,
        "deploy.result",
        vec![
            ("order", EventValue::U64(0)),
            ("wallet", EventValue::Data(address_bytes(WALLET))),
            ("operator", EventValue::Data(OPERATOR.to_vec())),
            ("attempt", EventValue::U64(1)),
            ("kind", EventValue::U64(0)),
            ("step", EventValue::U64(4)),
            ("code", EventValue::Data(vec![0; 32])),
            (
                "machine_id_sha256",
                EventValue::Data(Sha256::digest(b"mmmmmmmm").to_vec()),
            ),
            (
                "image_id_sha256",
                EventValue::Data(Sha256::digest(b"iiiiiiii").to_vec()),
            ),
            (
                "answer_sha256",
                EventValue::Data(Sha256::digest(&answer).to_vec()),
            ),
            ("failed_ids", EventValue::Data(Vec::new())),
        ],
    );
    event(
        &output,
        "deploy.success",
        vec![
            ("order", EventValue::U64(0)),
            ("wallet", EventValue::Data(address_bytes(WALLET))),
            ("operator", EventValue::Data(OPERATOR.to_vec())),
            ("address", EventValue::Data(vec![0xff; 66])),
        ],
    );
    assert_eq!(f.state, before);
    // Only a success answer is a recheck answer.
    let mut failed = failure(&sample, 4, "m", "i", 0);
    refused(
        &f.deploy_answer(own, &registration(&sample, 0), &recheck(&mut failed)),
        1002,
    );
}

#[test]
fn v12_rejects_tampered_signed_fields_and_requires_the_registered_release() {
    let (mut f, sample) = ready();
    let answer = failure(&sample, 0, "", "", 0);
    let mut unsigned = call(&answer);
    unsigned["answer_sig"] = json!("00".repeat(64));
    let sender = module_address();
    let stamp = registration(&sample, 0);
    refused(&f.deploy_answer(sender, &stamp, &unsigned), 1103);

    for at in [4usize, 36, 68, 139] {
        let mut changed = answer.clone();
        changed[at] ^= 1;
        let mut body = call(&answer);
        body["answer"] = json!(hex::encode(&changed));
        refused(&f.deploy_answer(sender, &stamp, &body), 1103);
    }

    let mut changed = answer.clone();
    changed[36] ^= 1;
    refused(&f.deploy_answer(sender, &stamp, &call(&changed)), 1103);

    changed[36] ^= 1;
    changed[68..132].copy_from_slice(&address_bytes(OTHER));
    changed[132..140].copy_from_slice(&8u64.to_be_bytes());
    let out = f.deploy_answer(sender, &stamp, &call(&changed));
    let forwarded = routed(&out, "deploy.order.failure", OTHER);
    assert_eq!(forwarded["order"], 8);
}

#[test]
fn v12_the_registration_names_the_operator_the_release_and_the_current_epoch() {
    let (mut f, sample) = ready();
    let own = module_address();
    let body = call(&success(&sample, "8.8.8.8", 0, 8));
    // Two module operators may use one order number; the registration tells them apart.
    for operator in [[0x77; 32], [0x78; 32]] {
        let module = owner::for_operator(operator);
        let mut record = registration(&sample, 0);
        record[..32].copy_from_slice(&operator);
        record[72..104].copy_from_slice(&module.id);
        let answer = hex::decode(body["answer"].as_str().unwrap()).unwrap();
        let signed = module.signed_digest(
            tee_market_api::module_identity::ANSWER,
            1,
            Sha256::digest(&answer).into(),
        );
        let mut signed_call = body.clone();
        signed_call["answer_sig"] = json!(hex::encode(key().sign(&signed).to_bytes()));
        let output = f.deploy_answer(common::avm(module.address), &record, &signed_call);
        assert_eq!(output.status_code, 0);
        for emitted in &output.event_intents {
            let fields = &emitted.fields_binary;
            assert!(
                fields.windows(32).any(|bytes| bytes == operator),
                "{}",
                emitted.event_name
            );
        }
    }
    let good = registration(&sample, 0);
    for at in 32..72 {
        let mut record = good.clone();
        record[at] ^= 1;
        refused(&f.deploy_answer(own, &record, &body), 1103);
    }
    // A changed stable ID cannot select another authority for the same sender.
    let mut foreign = good.clone();
    foreign[72] ^= 1;
    refused(&f.deploy_answer(own, &foreign, &body), 1001);
    // The operational generation in the registration must match the event.
    let mut stale = good.clone();
    stale[104..].copy_from_slice(&2u64.to_le_bytes());
    refused(&f.deploy_answer(own, &stale, &body), 1103);
    // The call alone, or a shorter registration, is not a `deploy_answer`.
    refused(&f.call(own, "tee.deploy_answer_v2", &body), 1002);
    refused(&f.deploy_answer(own, &good[..111], &body), 1002);
    refused(&f.raw(own, "tee.deploy_answer_v2", &good[..111]), 1002);
    // K4: a critical `nitro` change leaves the registrations of an older epoch without effect.
    f.now = (NITRO_CRITICAL_AT - 1) as u32;
    assert_eq!(f.deploy_answer(own, &good, &body).status_code, 0);
    f.now = NITRO_CRITICAL_AT as u32;
    refused(&f.deploy_answer(own, &good, &body), 1103);
    let again = registration(&sample, NITRO_CRITICAL_AT);
    for now in [NITRO_CRITICAL_AT, 1_880_000_000, 1_893_456_001] {
        f.now = now as u32;
        let output = f.deploy_answer(own, &again, &body);
        assert_eq!(
            routed(&output, "deploy.order.success", WALLET)["nitro_epoch"],
            NITRO_CRITICAL_AT,
            "no lifetime: a later time keeps the registration"
        );
    }
}

#[test]
fn v12_a_success_names_hardware_that_is_not_the_hash_of_an_all_zero_chip_id() {
    let (mut f, sample) = ready();
    let own = module_address();
    for (hardware, accepted) in [
        (Sha256::digest([0; 64]).into(), false),
        (Sha256::digest([0x63; 64]).into(), true),
        (Sha256::digest([0x71; 16]).into(), true),
    ] {
        let mut answer = success(&sample, "8.8.8.8", 0, 8);
        let (p, s) = cert(sample["admit"]["release_id"].as_str().unwrap(), hardware);
        answer[146..146 + 220].copy_from_slice(&[p, s].concat());
        let output = f.deploy_answer(own, &registration(&sample, 0), &call(&answer));
        if accepted {
            assert_eq!(
                routed(&output, "deploy.order.success", WALLET)["hw_identity"],
                hex::encode(hardware)
            );
        } else {
            refused(&output, 1103);
        }
    }
}

#[test]
fn v10_v12_malformed_answer_bytes_hex_widths_numbers_and_unknown_fields() {
    let (mut f, sample) = ready();
    let answer = failure(&sample, 0, "", "", 0);
    let good = call(&answer);
    let mut malformed = Vec::new();
    malformed.push(answer[..answer.len() - 1].to_vec());
    let mut trailing = answer.clone();
    trailing.push(0);
    malformed.push(trailing);
    let mut magic = answer.clone();
    magic[0] ^= 1;
    malformed.push(magic);
    let mut zero_attempt = answer.clone();
    zero_attempt[140..144].fill(0);
    malformed.push(zero_attempt);
    let mut excess = answer.clone();
    excess[144] = 17;
    malformed.push(excess);
    let mut bad_step = answer.clone();
    bad_step[178] = 6;
    malformed.push(bad_step);
    for bytes in malformed {
        refused(
            &f.deploy_answer(module_address(), &registration(&sample, 0), &call(&bytes)),
            1002,
        );
    }
    // V10: the greatest attempt is accepted and published whole.
    let mut last_attempt = answer.clone();
    last_attempt[140..144].fill(0xff);
    let output = f.deploy_answer(
        module_address(),
        &registration(&sample, 0),
        &call(&last_attempt),
    );
    assert_eq!(output.status_code, 0);
    assert_eq!(
        common::testing::field(&output.event_intents[0], "attempt"),
        Some(4_294_967_295)
    );
    for field in ["answer", "answer_sig"] {
        let mut missing = good.clone();
        missing.as_object_mut().unwrap().remove(field);
        refused(
            &f.deploy_answer(module_address(), &registration(&sample, 0), &missing),
            1002,
        );
    }
    for (field, value) in [
        ("order", json!(7)),
        ("wallet", address(WALLET)),
        ("module_pubkey", json!(hex::encode(pubkey()))),
        ("answer", json!(hex::encode_upper(&answer))),
        ("answer_sig", json!("00".repeat(63))),
        ("extra", json!(true)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        refused(
            &f.deploy_answer(module_address(), &registration(&sample, 0), &bad),
            1002,
        );
    }
    let raw = json_string(&good).unwrap();
    let duplicate = format!(
        r#"{{"answer":"{}",{}"#,
        good["answer"].as_str().unwrap(),
        &raw[1..]
    );
    refused(
        &f.raw(
            module_address(),
            "tee.deploy_answer_v2",
            &[registration(&sample, 0), abi(duplicate.as_bytes())].concat(),
        ),
        1002,
    );
}

#[test]
fn v12_success_accepts_opaque_address_bytes_and_enforces_only_the_codec_bound() {
    let (mut f, sample) = ready();
    let opaque = vec![0xff; 66];
    for endpoint in [Vec::new(), opaque.clone(), vec![0x80; 255]] {
        let answer = success_bytes(&sample, &endpoint, 0, 1);
        let body = call(&answer);
        let output = f.deploy_answer(module_address(), &registration(&sample, 0), &body);
        assert_eq!(output.status_code, 0);
        let forwarded = routed(&output, "deploy.order.success", WALLET);
        assert_eq!(forwarded["answer"], body["answer"]);
        assert_eq!(forwarded["answer_sig"], body["answer_sig"]);
        event(
            &output,
            "deploy.success",
            vec![
                ("order", EventValue::U64(7)),
                ("wallet", EventValue::Data(address_bytes(WALLET))),
                ("operator", EventValue::Data(OPERATOR.to_vec())),
                ("address", EventValue::Data(endpoint.clone())),
            ],
        );
        let emitted = output
            .event_intents
            .iter()
            .find(|e| e.event_name == "deploy.success")
            .unwrap();
        let bytes = aggregate_bytes(emitted);
        assert!(bytes <= 463);
        if endpoint.len() == 66 {
            assert_eq!(bytes, 274);
        }
    }
    // A one-byte length cannot encode 256 bytes. Appending a byte past the
    // declared 255-byte address corrupts the following image ID framing.
    let mut too_long = success_bytes(&sample, &vec![0x80; 255], 0, 1);
    let image = too_long.len() - 2;
    too_long.insert(image, 0x80);
    refused(
        &f.deploy_answer(
            module_address(),
            &registration(&sample, 0),
            &call(&too_long),
        ),
        1002,
    );
}

#[test]
fn v12_answer_encoding_refuses_duplicate_empty_resource_bad_tags_utf8_and_code_padding() {
    let (mut f, sample) = ready();
    let plain = failure(&sample, 0, "", "", 0);
    let mut variants = Vec::new();
    let mut kind = plain.clone();
    kind[145] = 2;
    variants.push(kind);
    let mut tag = prefix(&sample, 7, 1, 1);
    tag[145] = 2;
    tag.extend_from_slice(&plain[145..]);
    variants.push(tag);
    let mut empty = prefix(&sample, 7, 1, 0);
    empty[144] = 1;
    empty.extend_from_slice(&[0, 0]);
    empty.extend_from_slice(&plain[145..]);
    variants.push(empty);
    let mut duplicate = prefix(&sample, 7, 1, 0);
    duplicate[144] = 2;
    duplicate.extend_from_slice(&[0, 1, b'x', 0, 1, b'x']);
    duplicate.extend_from_slice(&plain[145..]);
    variants.push(duplicate);
    let mut utf8 = plain.clone();
    utf8[179] = 1;
    utf8.insert(180, 0xff);
    variants.push(utf8);
    let mut bad_code = plain.clone();
    bad_code[146] = 0xff;
    variants.push(bad_code);
    let mut nonzero_padding = plain.clone();
    nonzero_padding[156] = b'x';
    variants.push(nonzero_padding);
    let mut empty_code = plain.clone();
    empty_code[146..178].fill(0);
    variants.push(empty_code);
    let mut truncated_cert = success(&sample, "8.8.8.8", 0, 1);
    truncated_cert.truncate(200);
    variants.push(truncated_cert);
    let mut cert_magic = success(&sample, "8.8.8.8", 0, 1);
    cert_magic[146] ^= 1;
    variants.push(cert_magic);
    variants.push(success(&sample, "8.8.8.8", 0, 0));
    // T section 22.6: a success names the machine and the image, each on its own.
    let both = success(&sample, "8.8.8.8", 0, 1);
    let whole = f.deploy_answer(module_address(), &registration(&sample, 0), &call(&both));
    routed(&whole, "deploy.order.success", WALLET);
    for at in [146 + 220, both.len() - 2] {
        let mut one = both.clone();
        one.splice(at..at + 2, [0]);
        variants.push(one);
    }
    for answer in variants {
        refused(
            &f.deploy_answer(module_address(), &registration(&sample, 0), &call(&answer)),
            1002,
        );
    }
}

#[test]
fn v12_outer_object_is_strict_and_signed_u64_order_is_exact() {
    let (mut f, sample) = ready();
    let good = call(&failure(&sample, 0, "", "", 0));
    for raw in malformed_objects(&good) {
        refused(
            &f.raw(
                module_address(),
                "tee.deploy_answer_v2",
                &[registration(&sample, 0), abi(&raw)].concat(),
            ),
            1002,
        );
    }
    for raw in [
        b"7e0".as_slice(),
        b"7.0",
        b"-1",
        b"18446744073709551616",
        b"null",
    ] {
        refused(
            &f.raw(
                module_address(),
                "tee.deploy_answer_v2",
                &[
                    registration(&sample, 0),
                    abi(&replace_nested(&good, &["answer"], raw)),
                ]
                .concat(),
            ),
            1002,
        );
    }
    let mut answer = failure(&sample, 5, "m", "i", 0);
    answer[132..140].copy_from_slice(&u64::MAX.to_be_bytes());
    answer[140..144].copy_from_slice(&u32::MAX.to_be_bytes());
    let body = call(&answer);
    let out = f.deploy_answer(module_address(), &registration(&sample, 0), &body);
    assert_eq!(out.status_code, 0);
    assert_eq!(
        routed(&out, "deploy.order.failure", WALLET)["order"],
        u64::MAX
    );
}

#[test]
fn v12_signature_binds_the_v2_domain_and_sha256_of_exact_tda1() {
    let (mut f, sample) = ready();
    let answer = failure(&sample, 0, "", "", 0);
    let mut body = call(&answer);
    body["answer_sig"] = json!(hex::encode(key().sign(&answer).to_bytes()));
    refused(
        &f.deploy_answer(module_address(), &registration(&sample, 0), &body),
        1103,
    );
    body["answer_sig"] = json!(hex::encode(key().sign(&Sha256::digest(&answer)).to_bytes()));
    refused(
        &f.deploy_answer(module_address(), &registration(&sample, 0), &body),
        1103,
    );
    let mut prefixed = b"tee-deploy/v1/answer\0".to_vec();
    prefixed.extend_from_slice(&answer);
    body["answer_sig"] = json!(hex::encode(
        key().sign(&Sha256::digest(prefixed)).to_bytes()
    ));
    refused(
        &f.deploy_answer(module_address(), &registration(&sample, 0), &body),
        1103,
    );
    // V12: "`answer_sig` passes Ed25519 `verify_strict` under `module_pubkey`": the S + L form of
    // the module's signature, and a signature of the module's key whose R is the identity point,
    // which plain verification accepts, are bad answers.
    let digest = owner::digest(&answer);
    for signature in [
        non_canonical(key().sign(&digest).to_bytes()),
        identity_r(&key(), &digest),
    ] {
        body["answer_sig"] = json!(hex::encode(signature));
        refused(
            &f.deploy_answer(module_address(), &registration(&sample, 0), &body),
            1103,
        );
    }
}

/// V8: call #6 is retired. A whole `tee.check_deploy_cert` with a valid certificate of a registered
/// module, from the SNP or TDX verifier contract, is no method of this contract.
#[test]
fn v8_the_retired_certificate_call_is_malformed() {
    let (mut f, sample) = ready();
    let release = &sample["admit"]["release_id"];
    let (preimage, sig) = cert(release.as_str().unwrap(), Sha256::digest([0x63; 64]).into());
    let body = json!({
        "tee": {"v": 1, "platform": "snp", "release_id": hex::encode(RELEASE),
            "hw_identity": {"kind": "snp", "chip_id": "63".repeat(64), "key_type": "vcek"},
            "miner_pubkey": hex::encode(pubkey()), "key_manifest_hash": "66".repeat(32),
            "tool_keys": {}, "tcb_status": "UpToDate", "collateral_expires_at": 1_893_456_000,
            "attestation_hash": "77".repeat(32)},
        "submitter": address(OTHER),
        "binding": binding(WALLET),
        "deploy_cert": {"preimage": hex::encode(preimage), "sig": hex::encode(sig)},
        "expires_at": NOW + 100,
    });
    for sender in [shared("snp"), shared("tdx")] {
        refused(&f.call(sender, "tee.check_deploy_cert", &body), 1002);
    }
}

/// V12: a fresh answer has exactly `answer` and `answer_sig`. Extra copies of
/// signed fields from the former five-field form are refused, even if they agree.
#[test]
fn v12_fresh_answers_refuse_the_old_five_field_form() {
    let (mut f, sample) = ready();
    let answer = success(&sample, "8.8.8.8", 0, 1);
    let fresh = call(&answer);
    let historical = |order: u64, wallet: avm_contract_sdk::AccountAddress, key: [u8; 32]| {
        let mut b = fresh.clone();
        b["order"] = order.into();
        b["wallet"] = address(wallet);
        b["module_pubkey"] = hex::encode(key).into();
        b
    };
    let own = module_address();
    let stamp = registration(&sample, 0);
    let expected = f.deploy_answer(own, &stamp, &fresh);
    assert_eq!(expected.status_code, 0);
    let out = f.deploy_answer(own, &stamp, &historical(7, WALLET, pubkey()));
    refused(&out, 1002);
    for wrong in [
        historical(8, WALLET, pubkey()),
        historical(7, OWNER, pubkey()),
        historical(7, lookalikes(WALLET)[0], pubkey()),
        historical(7, WALLET, [0x33; 32]),
    ] {
        refused(&f.deploy_answer(own, &stamp, &wrong), 1002);
    }
    // Partial old forms and mixing the old form with a relay are refused too.
    let mut partial = historical(7, WALLET, pubkey());
    partial.as_object_mut().unwrap().remove("wallet");
    refused(&f.deploy_answer(own, &stamp, &partial), 1002);
    let mut no_key = historical(7, WALLET, pubkey());
    no_key.as_object_mut().unwrap().remove("module_pubkey");
    refused(&f.deploy_answer(own, &stamp, &no_key), 1002);
    let mut relayed = historical(7, WALLET, pubkey());
    relayed["relay"] = "certify".into();
    refused(&f.deploy_answer(own, &stamp, &relayed), 1002);
}

/// V4, M G6: an answer that attaches one unit less than `CALL_FEE` is refused whole.
#[test]
fn v4_an_answer_below_the_call_fee_is_neither_published_nor_forwarded() {
    let (mut f, sample) = ready();
    let answer = call(&success(&sample, "8.8.8.8", 0, 1));
    let answer = abi(&json_bytes(&answer).unwrap());
    let body = [registration(&sample, 0), answer].concat();
    let own = module_address();
    let before = f.state.clone();
    let required = tee_market_api::CALL_FEE + tee_market_api::VERIFIER_DEPLOY_RESULT_ROUTE;
    for value in [
        0,
        tee_market_api::CALL_FEE - 1,
        tee_market_api::CALL_FEE,
        required - 1,
    ] {
        refused(
            &f.raw_paying(own, "tee.deploy_answer_v2", &body, value),
            1007,
        );
    }
    assert_eq!(f.state, before);
    let output = f.raw_paying(own, "tee.deploy_answer_v2", &body, required);
    assert_eq!(
        routed(&output, "deploy.order.success", WALLET)["order"],
        json!(7)
    );
}

#[test]
fn v10_an_order_as_a_string_and_a_signature_of_another_length_are_malformed() {
    let (mut f, sample) = ready();
    let own = module_address();
    let stamp = registration(&sample, 0);
    let good = call(&failure(&sample, 0, "", "", 0));
    assert_eq!(f.deploy_answer(own, &stamp, &good).status_code, 0);
    let signature = good["answer_sig"].as_str().unwrap().to_owned();
    for (field, value) in [
        ("order", json!("7")),
        ("answer_sig", json!(signature[..126])),
        ("answer_sig", json!(format!("{signature}00"))),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        let output = f.deploy_answer(own, &stamp, &bad);
        assert_eq!(output.status_code, 1002, "{field}");
        refused(&output, 1002);
    }
}

#[test]
fn v10_the_result_of_the_last_attempt_has_the_eleven_fields_in_their_width() {
    let (mut f, sample) = ready();
    let mut answer = failure(&sample, 3, "m", "i", 3);
    answer[140..144].fill(0xff);
    let output = f.deploy_answer(module_address(), &registration(&sample, 0), &call(&answer));
    let result = &output.event_intents[0];
    assert_eq!(result.event_name, "deploy.result");
    let mut widths: Vec<_> = common::testing::fields(result)
        .into_iter()
        .map(|(name, bytes)| (name, bytes.len()))
        .collect();
    let mut expected = [
        ("order", 8),
        ("wallet", 64),
        ("operator", 32),
        ("attempt", 8),
        ("kind", 8),
        ("step", 8),
        ("code", 32),
        ("machine_id_sha256", 32),
        ("image_id_sha256", 32),
        ("answer_sha256", 32),
        ("failed_ids", 12),
    ]
    .map(|(name, width)| (name.to_owned(), width));
    widths.sort();
    expected.sort();
    assert_eq!(widths, expected);
    let mut code = [0; 32];
    code[..9].copy_from_slice(b"restarted");
    let fields: std::collections::BTreeMap<_, _> =
        common::testing::fields(result).into_iter().collect();
    assert_eq!(fields["attempt"], u64::from(u32::MAX).to_le_bytes());
    assert_eq!(fields["step"], 3u64.to_le_bytes());
    assert_eq!(fields["code"], code);
}

#[test]
fn the_deployment_result_cost_depends_only_on_the_failure_count() {
    let (mut f, sample) = ready();
    let stamp = registration(&sample, 0);
    let own = module_address();
    let before = f.state.clone();
    for (count, size) in [(0, 426), (1, 430), (16, 490)] {
        for len in [1, 255] {
            let machine = "m".repeat(len);
            let image = "i".repeat(len);
            for (method, answer, fields) in [
                (
                    "deploy.order.success",
                    success(&sample, "8.8.8.8", count, len),
                    7,
                ),
                (
                    "deploy.order.failure",
                    failure(&sample, 1, &machine, &image, count),
                    5,
                ),
            ] {
                let body = call(&answer);
                let out = f.deploy_answer(own, &stamp, &body);
                let sent = routed(&out, method, WALLET);
                assert_eq!(sent.as_object().unwrap().len(), fields + 1);
                assert_eq!(sent["module_wallet"], owner::identity());
                assert_eq!(sent["order"], 7);
                assert_eq!(sent["operator"], hex::encode(OPERATOR));
                assert_eq!(sent["module_pubkey"], hex::encode(pubkey()));
                assert_eq!(sent["answer"], hex::encode(&answer));
                assert_eq!(sent["answer_sig"], body["answer_sig"]);
                if fields == 7 {
                    assert_eq!(sent["hw_identity"], hex::encode(HARDWARE));
                    assert_eq!(sent["nitro_epoch"], 0);
                }
                let e = out
                    .event_intents
                    .iter()
                    .find(|e| e.event_name == "deploy.result")
                    .unwrap();
                assert_eq!(aggregate_bytes(e), size);
                assert_eq!(f.state, before);
            }
        }
    }
}

#[test]
fn replacing_a_stale_stamp_requires_the_freshly_registered_module_key() {
    let (mut f, sample) = ready();
    f.now = NITRO_CRITICAL_AT as u32;
    let old = call(&success(&sample, "8.8.8.8", 0, 1));
    refused(
        &f.deploy_answer(module_address(), &registration(&sample, 0), &old),
        1103,
    );
    let (next, output) = verified_module(&mut f, 1, false);
    let sent = routed(&output, "tee.verified", module_address());
    assert_eq!(sent["nitro_epoch"], NITRO_CRITICAL_AT);
    let stamp = registration(&next, sent["nitro_epoch"].as_u64().unwrap());
    let body = call(&success(&next, "8.8.8.8", 0, 1));
    let out = f.deploy_answer(module_address(), &stamp, &body);
    assert_eq!(
        routed(&out, "deploy.order.success", WALLET)["nitro_epoch"],
        NITRO_CRITICAL_AT
    );
}

#[test]
fn the_framed_answer_is_exact_even_after_a_valid_signature() {
    let (mut f, sample) = ready();
    let sender = module_address();
    let stamp = registration(&sample, 0);
    let body = call(&success(&sample, "8.8.8.8", 0, 1));
    let wire = [stamp.clone(), abi(&json_bytes(&body).unwrap())].concat();
    let before = f.state.clone();
    let mut extra = wire.clone();
    extra.push(0);
    for wrong in [&wire[..wire.len() - 1], &extra, &wire[stamp.len()..]] {
        refused(&f.raw(sender, "tee.deploy_answer_v2", wrong), 1002);
        assert_eq!(before, f.state);
    }
    for (field, val) in [
        (
            "answer",
            json!(body["answer"].as_str().unwrap().to_uppercase()),
        ),
        ("answer_sig", json!("ab".repeat(63))),
        ("answer_sig", json!("ab".repeat(65))),
        ("order", json!("7")),
        ("extra", json!(true)),
    ] {
        let mut bad = body.clone();
        bad[field] = val;
        refused(&f.deploy_answer(sender, &stamp, &bad), 1002);
        assert_eq!(before, f.state);
    }
    let out = f.raw(sender, "tee.deploy_answer_v2", &wire);
    assert_eq!(out.status_code, 0);
    assert_eq!(f.state, before);
}

#[test]
fn old_selector_is_closed_before_fee_or_decode() {
    let (mut f, sample) = ready();
    let before = f.state.clone();
    let answer = failure(&sample, 0, "", "", 0);
    let mut body = call(&answer);
    body["answer_sig"] = json!(hex::encode(key().sign(&Sha256::digest(&answer)).to_bytes()));
    let legacy = [
        &registration(&sample, 0)[..72],
        &abi(&json_bytes(&body).unwrap()),
    ]
    .concat();
    for value in [0, PAID] {
        refused(
            &f.raw_paying(
                wallet_address(&pubkey()),
                "tee.deploy_answer",
                &legacy,
                value,
            ),
            1002,
        );
        assert_eq!(before, f.state);
    }
}
