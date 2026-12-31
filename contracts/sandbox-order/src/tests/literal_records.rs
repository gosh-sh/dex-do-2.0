//! The literal events of an order, the hand-written Purchase, and the bounds of its times.
use super::*;

fn unchanged(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
}

/// The one event of `out`: its literal name, the ordinary class, the order as its one topic and
/// exactly the typed fields.
fn assert_event(
    out: &MessageOutput,
    order: AccountAddress,
    name: &str,
    fields: &[(&str, EventValue)],
) {
    let e = &out.event_intents[0];
    if name == "tee.sandbox.rekey" {
        assert!(out.event_intents[1..]
            .iter()
            .all(|e| e.event_name == "tee.sandbox.session"));
    } else {
        assert_eq!(out.event_intents.len(), 1);
    }
    assert_eq!(e.event_name, name);
    assert_eq!(e.event_class, 1300);
    assert_eq!(e.topics, [[order.dapp_id, order.account_id].concat()]);
    assert_eq!(e.fields_binary, common::event_fields(fields));
}

/// GOSH Sandbox §2, Extensions X7.1, X12, X13: the rekey, authorization and sweep events.
#[test]
fn the_rekey_authorization_and_sweep_events_are_exact() {
    let (order, s, c) = delivered();
    let (record, session, body) = successor(&c, order, 1, sha256(&c.opening(order)), 0x51);
    let rekeyed = rekey_call(order, &s, wallet(c.seller), body, T0 + 20);
    let data = |h: [u8; 32]| EventValue::Data(h.to_vec());
    assert_event(
        &rekeyed,
        order,
        "tee.sandbox.rekey",
        &[
            ("binding_sha256", data(record.sha256())),
            ("boot_sha256", data(record.boot_sha256)),
            ("evidence_sha256", data(record.evidence_sha256)),
            ("generation", EventValue::U64(1)),
            ("session_sha256", data(session.sha256())),
            (
                "signature",
                EventValue::Data(sk(30).sign(&record.sha256()).to_bytes().to_vec()),
            ),
        ],
    );
    assert_eq!(
        t::joined_numbered(&rekeyed.event_intents, "tee.sandbox.session", "data"),
        session.to_canonical()
    );
    let closed = t::applied(&s, &close(order, &s, wallet(1), T0 + 11));
    let swept = sweep_call(order, &closed, wallet(1), SWEEP_COST + 9);
    let amount = [("amount", EventValue::U128(9))];
    assert_event(&swept, order, "tee.sandbox.refund_sent", &amount);

    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let authorized = authorize_call(order, &s, wallet(BUYER), &d, &o, &sk(30), FEES);
    assert_event(
        &authorized,
        order,
        "tee.sandbox.order_authorized",
        &[("order_sha256", data(o.sha256()))],
    );
}

/// GOSH Sandbox §2: the class of the discovery event is the number of the first eight bytes of
/// BLAKE3 of its name, little-endian; every other event has the ordinary class.
#[test]
fn the_discovery_event_class_is_the_literal_name_hash() {
    let init = init_bytes(&terms());
    let out = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    assert_eq!(out.event_intents[0].event_name, "tee.sandbox.order_created");
    let hash = blake3(b"tee.sandbox.order_created");
    let class = u64::from_le_bytes(hash[..8].try_into().unwrap());
    assert_eq!(class, 14_966_294_532_570_865_489);
    assert_eq!(out.event_intents[0].event_class, class);
}

/// Extensions X7.1: Purchase is the canonical record of exactly these eight members of the
/// CoveredOrder, and the Book is told its SHA-256.
#[test]
fn the_book_is_told_the_hash_of_the_hand_written_purchase() {
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let text = format!(
        concat!(
            r#"{{"authorization_id":"{}","body_sha256":"{}","book":"{}","buyer_wallet":"{}","#,
            r#""fuel_fee_shells":"99","method":"{}","nonce":"7","value":"010200000005"}}"#
        ),
        "1d".repeat(32),
        "0b".repeat(32),
        "5b".repeat(64),
        hex(&wallet(BUYER)),
        id("market.order"),
    );
    let out = authorize_call(order, &s, wallet(BUYER), &d, &o, &sk(30), FEES);
    let body = tee_market_api::codec::body_bytes(&out.outbound_intents[0].body).unwrap();
    let told = SandboxReferral::from_canonical(body).unwrap();
    assert_eq!(told.purchase_sha256, sha256(text.as_bytes()));
}

/// Sandbox §4: the certificate's aux key opens the sending wallet; the selected seller cannot
/// deliver under a certificate that names another key.
#[test]
fn the_selected_seller_delivers_only_under_its_own_key() {
    let (order, s) = created();
    let c = Seller::new(SELLER);
    let opening = c.opening(order);
    let deliver = |aux: [u8; 32]| {
        let mut certificate = c.certificate(order, &opening);
        let mut pre = Certificate::parse(&certificate).unwrap().preimage;
        assert_eq!(pre.aux, pk(SELLER));
        pre.aux = aux;
        let signature = sk(c.parent).sign(&sha256(&pre.to_bytes())).to_bytes();
        certificate = Certificate {
            preimage: pre,
            signature,
        }
        .to_bytes();
        let carrier = Carrier {
            registration: c.registration(),
            certificate,
            delivery: Some(&opening),
        };
        deliver_as(&c, order, &s, common::abi_bytes(&carrier.encode()))
    };
    assert_eq!(deliver(pk(SELLER)).status_code, 0);
    unchanged(&deliver(pk(41)), status::UNAUTHORIZED);
}

/// Sandbox §5: `init_time <= issued_at`; a delivery decided in the block of the init counts.
#[test]
fn a_certificate_of_the_init_block_delivers() {
    let (order, s) = created();
    let deliver = |issued_at: u64| {
        let mut c = Seller::new(SELLER);
        c.issued_at = issued_at;
        c.stamped_at = u64::from(T0) - 1;
        deliver_as(&c, order, &s, c.body(order, &c.opening(order)))
    };
    let t0 = u64::from(T0);
    assert_eq!(State::from_bytes(&s).unwrap().init_time, t0);
    assert_eq!(deliver(t0).status_code, 0);
    unchanged(&deliver(t0 - 1), status::BAD_CERT);
}

/// Sandbox §§2, 5: the seconds of an order are bounded at init by a duration of u64 seconds and at
/// delivery by an end of u64 seconds.
#[test]
fn the_duration_and_the_paid_end_are_checked_at_their_bounds() {
    let salt = sbc3::order_salt(&NONCE);
    let created = |seconds| {
        let mut x = terms();
        x.seconds = seconds;
        x.price_per_second = 1;
        let init = init_bytes(&x);
        (
            x,
            order_of(&init),
            deploy(&init, pk(1), pk(1), &salt, u128::MAX),
        )
    };
    let deliver = |seconds| {
        let (x, order, out) = created(seconds);
        assert_eq!(out.status_code, 0);
        let c = Seller::new(SELLER);
        let mut m = c.session(order);
        m.terms_sha256 = x.sha256();
        let opening = Delivery {
            manifest: m,
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical();
        let s = t::state(&out);
        let mut call = Call::new(
            order,
            Caller::Internal(avm(Address(wallet(c.seller)))),
            method::STREAM_INVOICE,
            c.body(order, &opening),
            T0 + 10,
        );
        call.balance = vec![(SHELL_CURRENCY_ID, u128::MAX)];
        let out = t::call::<SandboxOrder>(&s, call);
        (s, out)
    };
    let longest = u64::MAX - u64::from(T0);
    unchanged(&created(longest + 1).2, status::MALFORMED);
    // Delivered 10 seconds later, the original representable duration can overflow.
    unchanged(&deliver(longest).1, status::MALFORMED);
    let start = u64::from(T0) + 10;
    let fits = u64::MAX - start;
    unchanged(&deliver(fits + 1).1, status::MALFORMED);
    let (s, out) = deliver(fits);
    assert_eq!(out.status_code, 0);
    let active = State::from_bytes(&t::applied(&s, &out)).unwrap();
    assert_eq!(active.ends_at, u64::MAX);
}

/// Extensions X13: a native credit that arrives after the close changes no state, and the
/// customer's sweep returns it.
#[test]
fn a_credit_after_the_close_is_swept() {
    let (order, active, _) = delivered();
    let closed = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let credit = SWEEP_COST + 77;
    let mut c = Call::new(
        order,
        Caller::Internal(t::at(9)),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        T0 + 12,
    );
    c.value = vec![(SHELL_CURRENCY_ID, credit)];
    c.balance = c.value.clone();
    let late = t::call::<SandboxOrder>(&closed, c);
    assert_eq!(late.status_code, 0);
    assert!(late.outbound_intents.is_empty() && late.event_intents.is_empty());
    assert_eq!(t::applied(&closed, &late), closed);
    assert_swept(&sweep_call(order, &closed, wallet(1), credit), &closed, 77);
}

/// Sandbox §2: incompatible or malformed Terms are refused before any state or event.
#[test]
fn malformed_terms_leave_no_state_and_no_event() {
    let salt = sbc3::order_salt(&NONCE);
    let send = |init: &[u8]| deploy(init, pk(1), pk(1), &salt, u128::MAX);
    let ordinary = init_bytes(&terms());
    assert_eq!(send(&ordinary).status_code, 0);
    assert_eq!(send(&init_bytes(&inference_terms())).status_code, 0);
    let mut uncovered = terms();
    uncovered.referral_policy.covered = true;
    let mut overflow = terms();
    overflow.seconds = u64::MAX;
    overflow.price_per_second = 1;
    let mut spaced = ordinary.clone();
    spaced.insert(1, b' ');
    let without_policy = String::from_utf8(ordinary)
        .unwrap()
        .replace(r#""inference":false"#, r#""inference":true"#);
    for init in [
        init_bytes(&uncovered),
        init_bytes(&overflow),
        spaced,
        without_policy.into_bytes(),
    ] {
        unchanged(&send(&init), status::MALFORMED);
    }
}

/// GOSH Sandbox §8, G11: a refused referral is reported with the Book that refused it; neither a
/// refused nor an accepted outcome sends anything.
#[test]
fn a_refused_referral_event_names_the_book_and_sends_nothing() {
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let sent = authorize_call(order, &s, wallet(BUYER), &d, &o, &sk(30), FEES);
    let s = t::applied(&s, &sent);
    let handler = sent.callback_intents[0].handler_method_id;
    let book = sent.outbound_intents[0].destination;
    let answered = |status_code| {
        let mut c = Call::new(order, Caller::Internal(book), handler, Vec::new(), T0 + 30);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [0xcc; 32],
            cause_address: order,
            status_code,
        });
        let out = t::call::<SandboxOrder>(&s, c);
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        out
    };
    assert!(answered(0).event_intents.is_empty());
    let out = answered(1001);
    let [event] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.event_name, "tee.call.failed");
    assert_eq!(t::field(event, "status"), Some(1001));
    let fields = t::fields(event);
    assert!(fields.contains(&("cause_msg_hash".into(), vec![0xcc; 32])));
    assert!(fields.contains(&("to".into(), BOOK.to_vec())));
}

/// GOSH Sandbox §5, Extensions X13: a customer wallet that fails to take its refund undoes neither
/// the close nor its money: the order stays CLOSED and the sweep sends what came back.
#[test]
fn a_refund_that_its_wallet_refused_waits_for_the_sweep() {
    let (order, s) = created();
    let closed = close(order, &s, wallet(1), T0 + 1);
    let s = t::applied(&s, &closed);
    let refund = &closed.outbound_intents[0];
    assert_eq!(refund.destination, avm(Address(wallet(1))));
    let back = refund.extra[0].amount;
    let mut c = Call::new(
        order,
        Caller::Internal(refund.destination),
        method::RECEIVE,
        Vec::new(),
        T0 + 2,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0xcc; 32],
        cause_address: order,
        status_code: 1002,
    });
    c.value = vec![(SHELL_CURRENCY_ID, back)];
    c.balance = c.value.clone();
    let out = t::call::<SandboxOrder>(&s, c);
    assert_eq!(t::applied(&s, &out), s);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert_eq!(State::from_bytes(&s).unwrap().phase, CLOSED_PHASE);
    let swept = sweep_call(order, &s, wallet(1), back);
    assert_swept(&swept, &s, back - SWEEP_COST);
}

/// GOSH Sandbox §8, C16.1: the `method` of a refused referral is the position of its authorization
/// in the order, counted from 1.
#[test]
fn a_refused_referral_names_the_position_of_its_authorization() {
    let (order, mut s, d) = covered_delivery();
    let mut handlers = Vec::new();
    for nonce in [7, 8] {
        let o = CoveredOrder {
            nonce,
            authorization_id: [nonce as u8; 32],
            ..covered_order(order, &d)
        };
        let sent = authorize_call(order, &s, wallet(BUYER), &d, &o, &sk(30), FEES);
        assert_eq!(sent.status_code, 0, "{sent:?}");
        handlers.push(sent.callback_intents[0].handler_method_id);
        s = t::applied(&s, &sent);
    }
    for (position, handler) in (1..).zip(handlers) {
        let book = Caller::Internal(avm(Address(BOOK)));
        let mut c = Call::new(order, book, handler, Vec::new(), T0 + 30);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [0xc0 + position as u8; 32],
            cause_address: order,
            status_code: 1001,
        });
        let out = t::call::<SandboxOrder>(&s, c);
        assert_eq!(out.status_code, 0);
        assert_event(
            &out,
            order,
            "tee.call.failed",
            &[
                (
                    "cause_msg_hash",
                    EventValue::Data(vec![0xc0 + position as u8; 32]),
                ),
                ("method", EventValue::U64(position)),
                ("status", EventValue::U64(1001)),
                ("to", EventValue::Address(avm(Address(BOOK)))),
            ],
        );
        s = t::applied(&s, &out);
    }
}
