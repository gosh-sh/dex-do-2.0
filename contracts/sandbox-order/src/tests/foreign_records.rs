//! Records that belong to another lease, another delivery, another network or another protocol
//! open nothing on an order.
use super::*;

fn unchanged(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
}

fn hexed(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Sandbox §2: the Init takes only a network of 32 bytes and a package vector of 352 bytes.
#[test]
fn init_takes_only_the_exact_network_and_package_vector_lengths() {
    let init = String::from_utf8(init_bytes(&terms())).unwrap();
    let salt = sbc3::order_salt(&NONCE);
    let with = |bytes: &[u8], other: &[u8]| {
        assert_eq!(init.matches(&hexed(bytes)).count(), 1);
        let changed = init.replace(&hexed(bytes), &hexed(other));
        deploy(changed.as_bytes(), pk(1), pk(1), &salt, R + FEES)
    };
    assert_eq!(vector().len(), 352);
    for field in [&NETWORK[..], &vector()[..]] {
        assert_eq!(with(field, field).status_code, 0);
        unchanged(&with(field, &field[1..]), status::MALFORMED);
        unchanged(&with(field, &[field, &[0]].concat()), status::MALFORMED);
    }
}

/// Sandbox §4: a TMU4 certificate of an inference stream delivers nothing, and neither does the
/// order's own certificate under the TMU4 name.
#[test]
fn an_inference_certificate_delivers_no_sandbox() {
    let (order, s) = created();
    let seller = Seller::new(SELLER);
    let opening = seller.opening(order);
    let deliver = |certificate: [u8; 187], delivery| {
        let carrier = Carrier {
            registration: seller.registration(),
            certificate,
            delivery,
        };
        deliver_as(&seller, order, &s, common::abi_bytes(&carrier.encode()))
    };
    let own = seller.certificate(order, &opening);
    assert_eq!(deliver(own, Some(&opening)).status_code, 0);
    let signed = |mut bytes: [u8; 187]| {
        let signature = sk(seller.parent).sign(&sha256(&bytes[..123]));
        bytes[123..].copy_from_slice(&signature.to_bytes());
        bytes
    };
    assert_eq!(signed(own), own, "the same signature as the order's own");
    let mut renamed = own;
    renamed[..4].copy_from_slice(b"TMU5");
    unchanged(&deliver(signed(renamed), Some(&opening)), status::BAD_CERT);
    let inference = tee_market_api::Tmu5 {
        miner_pubkey: pk(seller.parent),
        context: sbc3::scope(
            &NETWORK,
            &Address::new(order.dapp_id, order.account_id).0,
            &wallet(SELLER),
        ),
        model_hash: sha256(&opening),
        usage: vec![
            tee_market_api::LineCount { line: 0, count: 1 },
            tee_market_api::LineCount { line: 4, count: 1 },
        ],
        first_token_ms: 1,
        generation_ms: 1,
        status: 1,
        code: 200,
    };
    // The certificate of an inference is two bytes longer than the place of the order's own one.
    let mut foreign = inference.preimage().to_vec();
    foreign.extend(sk(seller.parent).sign(&sha256(&foreign)).to_bytes());
    assert_eq!(foreign.len(), own.len() + 2);
    let carrier = Carrier {
        registration: seller.registration(),
        certificate: own,
        delivery: None,
    };
    let carrier = carrier.encode();
    let at = carrier.windows(own.len()).position(|w| w == own).unwrap();
    let carrier = [&carrier[..at], &foreign, &carrier[at + own.len()..]].concat();
    unchanged(
        &deliver_as(&seller, order, &s, common::abi_bytes(&carrier)),
        status::MALFORMED,
    );
}

/// Extensions X12: a rekey opens the committed Delivery only; another valid Delivery of the same
/// seller, lease and Terms cannot choose the accounting key.
#[test]
fn a_rekey_with_another_delivery_opening_is_refused() {
    let (order, s, c) = delivered();
    let committed = Delivery::from_canonical(&c.opening(order)).unwrap();
    let from = wallet(c.seller);
    let (record, session, body) = successor(&c, order, 1, committed.sha256(), 0x51);
    assert_eq!(rekey_call(order, &s, from, body, T0 + 20).status_code, 0);
    let mut other = committed.clone();
    other.manifest.accounting_pubkey = pk(31);
    let mut own_session = session.clone();
    own_session.accounting_pubkey = pk(31);
    let own_record = Rekey {
        delivery_sha256: other.sha256(),
        previous_binding_sha256: other.sha256(),
        session_sha256: own_session.sha256(),
        ..record
    };
    for (delivery, record, session, signer) in [
        (&other, &record, &session, 30),
        (&other, &own_record, &own_session, 31),
    ] {
        let body = rekey_body(delivery, record, session, &sk(signer));
        unchanged(
            &rekey_call(order, &s, from, body, T0 + 20),
            status::MALFORMED,
        );
    }
}

/// Extensions X7.1: a new authorization needs an ACTIVE order before its paid end.
#[test]
fn only_an_active_order_before_its_end_authorizes_a_purchase() {
    let (order, active, d) = covered_delivery();
    let o = covered_order(order, &d);
    let ends_at = u32::try_from(State::from_bytes(&active).unwrap().ends_at).unwrap();
    let call = |state: &[u8], time| {
        let mut c = authorization(order, wallet(BUYER), &d, &o, &sk(30), FEES);
        c.time = time;
        t::call::<SandboxOrder>(state, c)
    };
    assert_eq!(call(&active, ends_at - 1).status_code, 0);
    unchanged(&call(&active, ends_at), status::CLOSED);
    let init = init_bytes(&inference_terms());
    let pending = t::state(&deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R));
    assert_eq!(State::from_bytes(&pending).unwrap().phase, PENDING);
    unchanged(&call(&pending, T0 + 20), status::CLOSED);
}

/// Extensions X7.1: the authorization opens the order's own committed Delivery and names its
/// network; the same signed purchase for another of either is refused.
#[test]
fn an_authorization_for_another_delivery_or_network_is_refused() {
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let ask = |d: &Delivery, o: &CoveredOrder| {
        authorize_call(order, &s, wallet(BUYER), d, o, &sk(30), FEES)
    };
    assert_eq!(ask(&d, &o).status_code, 0);
    let mut other = d.clone();
    other.evidence_sha256 = [3; 32];
    unchanged(
        &ask(&other, &covered_order(order, &other)),
        status::MALFORMED,
    );
    unchanged(&ask(&other, &o), status::MALFORMED);
    let foreign = CoveredOrder {
        network: [0x12; 32],
        ..o.clone()
    };
    unchanged(&ask(&d, &foreign), status::MALFORMED);
    let undelivered = CoveredOrder {
        delivery_sha256: [0; 32],
        ..o
    };
    unchanged(&ask(&d, &undelivered), status::MALFORMED);
}

/// Interfaces §2: `sandbox.release_daughter` needs both members, each once.
#[test]
fn a_daughter_release_needs_the_operator_and_the_order() {
    let (order, active, _) = delivered();
    let s = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let both = SandboxReleaseDaughter {
        operator: [0x66; 32],
        order: 7,
    };
    let both = String::from_utf8(both.to_canonical()).unwrap();
    let (operator, number) = both.split_once(',').unwrap();
    assert!(operator.starts_with(r#"{"operator""#) && number.starts_with(r#""order""#));
    assert_eq!(release(order, &s, both.as_bytes(), FEES).status_code, 0);
    for body in [
        format!("{operator}}}"),
        format!("{{{number}"),
        both.replace(r#""7"}"#, r#""7","x":"1"}"#),
        "{}".to_string(),
    ] {
        unchanged(
            &release(order, &s, body.as_bytes(), FEES),
            status::MALFORMED,
        );
    }
}

/// GOSH Sandbox §8: the failed-call event names the refusing address, the method, the status and
/// the cause, exactly.
#[test]
fn a_failed_release_event_names_the_order_contract_that_refused() {
    let (order, active, _) = delivered();
    let s = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let from = avm(k1::order_of(&k1::shared(&NETWORK, &t::ids()), &[0x66; 32]));
    let mut c = Call::new(
        order,
        Caller::Internal(from),
        id(ORDER_RELEASE_DAUGHTER),
        Vec::new(),
        T0 + 30,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0xcc; 32],
        cause_address: order,
        status_code: 1305,
    });
    let out = t::call::<SandboxOrder>(&s, c);
    let [event] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.event_name, "tee.call.failed");
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("cause_msg_hash", EventValue::Data(vec![0xcc; 32])),
            (
                "method",
                EventValue::U64(id("miner.order.release_daughter"))
            ),
            ("status", EventValue::U64(1305)),
            ("to", EventValue::Address(from)),
        ])
    );
}
