//! Lines of the case table about one order: who may end it and what a second end does, the bodies
//! of the calls without a delivery, and the exact release of its daughter.
use super::*;

const COST: u128 = SANDBOX_RELEASE_DAUGHTER_FUNDING;

fn unchanged(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
    assert!(out.event_intents.is_empty() && out.callback_intents.is_empty());
}

/// GOSH Sandbox §5 `sandbox.close`: the customer ends an ACTIVE order at any time and a stranger
/// from its paid end on. The first close pays the whole rest once and emits one event; a close
/// after it, of the customer or of a stranger, pays and emits nothing.
#[test]
fn a_second_close_of_a_delivered_order_moves_nothing() {
    let (order, s, _) = delivered();
    let end = T0 + 10 + 3_600;
    unchanged(&close(order, &s, wallet(9), end - 1), status::UNAUTHORIZED);
    for (from, time) in [(1, end - 1), (9, end)] {
        let out = close(order, &s, wallet(from), time);
        assert_eq!(out.status_code, 0);
        assert_eq!(addr(out.outbound_intents[0].destination).0, wallet(SELLER));
        assert_eq!(
            out.outbound_intents[0].extra[0].amount,
            if time == end { R } else { R - 5 }
        );
        assert_eq!(addr(out.outbound_intents[1].destination).0, wallet(1));
        let [event] = &out.event_intents[..] else {
            panic!("one event: {out:?}")
        };
        assert_eq!(event.event_name, "tee.sandbox.lease_closed");
        let closed = t::applied(&s, &out);
        for again in [1, 9] {
            unchanged(
                &close(order, &closed, wallet(again), end + 1),
                status::CLOSED,
            );
        }
    }
}

/// Interfaces §2 and Extensions X4: a close takes no member and an authorization each of its
/// three.
#[test]
fn a_close_takes_no_member_and_an_authorization_all_three() {
    let (order, s, _) = delivered();
    let body = common::abi_bytes(br#"{"x":"1"}"#);
    let out = invoke(order, &s, wallet(1), id(SANDBOX_CLOSE), body, T0 + 20, FEES);
    unchanged(&out, status::MALFORMED);
    let (order, s, d) = covered_delivery();
    let o = covered_order(order, &d);
    let good = authorization(
        order,
        wallet(BUYER),
        &d,
        &o,
        &sk(30),
        SANDBOX_REFERRAL_FUNDING,
    );
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let three = [
        format!("\"delivery\":{}", text(d.to_canonical())),
        format!("\"order\":{}", text(o.to_canonical())),
        format!(
            "\"signature\":\"{}\"",
            hex(&sk(30).sign(&o.sha256()).to_bytes())
        ),
    ];
    let send = |members: &[String]| {
        let mut c = good.clone();
        c.body = common::abi_bytes(format!("{{{}}}", members.join(",")).as_bytes());
        t::call::<SandboxOrder>(&s, c)
    };
    assert_eq!(send(&three).status_code, 0);
    for n in 0..3 {
        let mut less = three.to_vec();
        less.remove(n);
        unchanged(&send(&less), status::MALFORMED);
    }
}

/// GOSH Sandbox §5 and Interfaces §2 `sandbox.release_daughter`: any caller releases the daughter
/// of a CLOSED order, also a second time, with the same message to the order contract of the
/// operator and one `release_requested`; a PENDING or an ACTIVE order is not ready, and the body has the two members alone,
/// the operator with 32 bytes and the number as the text of a U64.
#[test]
fn a_release_is_the_same_message_each_time_and_takes_two_exact_members() {
    let p = "66".repeat(32);
    let body = |operator: &str, number: &str| {
        format!(r#"{{"operator":"{operator}","order":{number}}}"#).into_bytes()
    };
    let good = body(&p, r#""12""#);
    let (order, pending) = created();
    unchanged(&release(order, &pending, &good, COST), status::NOT_READY);
    let (order, active, _) = delivered();
    unchanged(&release(order, &active, &good, COST), status::NOT_READY);
    let mut s = t::applied(&active, &close(order, &active, wallet(1), T0 + 11));
    let r7 = k1::order_of(&k1::shared(&NETWORK, &t::ids()), &[0x66; 32]);
    for _ in 0..2 {
        let out = release(order, &s, &good, COST);
        assert_eq!(out.status_code, 0, "{out:?}");
        let [m] = &out.outbound_intents[..] else {
            panic!("one message: {out:?}")
        };
        assert_eq!(addr(m.destination), r7);
        assert_eq!(m.method_id, id("miner.order.release_daughter"));
        assert_eq!(
            tee_market_api::codec::body_bytes(&m.body).unwrap(),
            br#"{"order":12}"#
        );
        let [event] = &out.event_intents[..] else {
            panic!("one event: {out:?}")
        };
        assert_eq!(event.event_name, "tee.sandbox.release_requested");
        let fields = [
            ("operator", vec![0x66; 32]),
            ("order", 12u64.to_le_bytes().to_vec()),
        ];
        assert_eq!(
            t::fields(event),
            fields.map(|(name, value)| (name.to_string(), value))
        );
        let after = t::applied(&s, &out);
        assert_eq!(after, s, "the order keeps its state");
        s = after;
    }
    for bad in [
        body(&p.repeat(2), r#""12""#),
        body(&hex(&r7.0), r#""12""#),
        body(&p, "12"),
        body(&p, r#""18446744073709551616""#),
        format!(r#"{{"operator":"{p}"}}"#).into_bytes(),
        br#"{"order":"12"}"#.to_vec(),
        format!(r#"{{"destination":"{p}","operator":"{p}","order":"12"}}"#).into_bytes(),
    ] {
        unchanged(&release(order, &s, &bad, COST), status::MALFORMED);
    }
}

/// Extensions X12: the delivery commits generation 0, the hash of the Delivery bytes and the hash
/// of the Session bytes inside them.
#[test]
fn a_delivery_commits_generation_zero_and_two_hashes_of_its_own_bytes() {
    let (order, s) = created();
    let c = Seller::new(SELLER);
    let opening = c.opening(order);
    let out = deliver_as(&c, order, &s, c.body(order, &opening));
    let state = State::from_bytes(&t::applied(&s, &out)).unwrap();
    let text = std::str::from_utf8(&opening).unwrap();
    let from = text.find(r#""manifest":"#).unwrap() + r#""manifest":"#.len();
    let mut depth = 0;
    let len = text[from..]
        .find(|x| {
            depth += i32::from(x == '{') - i32::from(x == '}');
            depth == 0
        })
        .unwrap();
    let session = &text[from..=from + len];
    assert_eq!(state.current_generation, 0);
    assert_eq!(state.current_binding_sha256, sha256(opening.as_slice()));
    assert_eq!(state.current_session_sha256, sha256(session.as_bytes()));
}

#[test]
fn closing_and_delivery_at_one_time_never_pay_the_rent_twice() {
    let (order, pending) = created();
    let seller = Seller::new(40);
    let deliver = |state: &[u8]| {
        deliver_as(
            &seller,
            order,
            state,
            seller.body(order, &seller.opening(order)),
        )
    };
    let cancel = |state: &[u8], balance| {
        invoke(
            order,
            state,
            wallet(1),
            id(SANDBOX_CLOSE),
            common::abi_bytes(b"{}"),
            T0 + 10,
            balance,
        )
    };
    let refund = cancel(&pending, R + FEES);
    assert_eq!(refund.status_code, 0);
    let [back] = &refund.outbound_intents[..] else {
        panic!("one refund")
    };
    assert_eq!(addr(back.destination).0, wallet(1));
    assert_eq!(back.extra[0].amount, R + FEES - SWEEP_COST);
    unchanged(&deliver(&t::applied(&pending, &refund)), status::CLOSED);

    let delivered = deliver(&pending);
    assert_eq!(delivered.status_code, 0);
    assert!(delivered.outbound_intents.is_empty());
    let active = t::applied(&pending, &delivered);
    unchanged(&deliver(&active), status::CLOSED);
    let closed = cancel(&active, R + FEES);
    assert_eq!(closed.status_code, 0);
    let [rest] = &closed.outbound_intents[..] else {
        panic!("return full rent, no elapsed seconds")
    };
    assert_eq!(addr(rest.destination).0, wallet(1));
    assert_eq!(rest.extra[0].amount, R + FEES - SWEEP_COST);
    assert_eq!(t::field(&closed.event_intents[0], "paid"), Some(0));
}

#[test]
fn the_delivery_keeps_full_escrow_and_both_settlement_routes() {
    let (order, pending) = created();
    let seller = Seller::new(40);
    let cost = R + 2 * SWEEP_COST;
    unchanged(
        &redeliver(&seller, order, &pending, 0, cost - 1),
        status::NOT_COVERED,
    );
    let out = redeliver(&seller, order, &pending, 0, cost);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert_eq!(
        State::from_bytes(&t::applied(&pending, &out)).unwrap().rent,
        R
    );
}

#[test]
fn the_lease_authorization_is_bound_to_the_buyer_and_is_silent_on_replay() {
    let (order, active, delivery) = covered_delivery();
    let good = covered_order(order, &delivery);
    let buyer = wallet(BUYER);
    let main = wallet(1);
    let mut dirty = delivery.clone();
    dirty.evidence_sha256[0] ^= 1;
    let ask = |caller, d: &Delivery, record: &CoveredOrder, key| {
        authorize_call(
            order,
            &active,
            caller,
            d,
            record,
            &sk(key),
            SANDBOX_REFERRAL_FUNDING,
        )
    };
    unchanged(&ask(main, &delivery, &good, 30), 1001);
    unchanged(&ask(buyer, &dirty, &good, 30), 1002);
    unchanged(&ask(buyer, &delivery, &good, BUYER), 1401);
    for wrong in [
        CoveredOrder {
            network: [0x33; 32],
            ..good.clone()
        },
        CoveredOrder {
            terms_sha256: [0; 32],
            ..good.clone()
        },
        CoveredOrder {
            lease: [0; 64],
            ..good.clone()
        },
        CoveredOrder {
            buyer_wallet: main,
            ..good.clone()
        },
        CoveredOrder {
            method: method::MARKET_SELL,
            ..good.clone()
        },
    ] {
        unchanged(&ask(buyer, &delivery, &wrong, 30), 1002);
    }
    let out = ask(buyer, &delivery, &good, 30);
    assert_eq!(out.status_code, 0);
    let [notice] = &out.event_intents[..] else {
        panic!()
    };
    assert_eq!(notice.topics.len(), 1);
    assert_eq!(
        t::fields(notice),
        [("order_sha256".into(), good.sha256().to_vec())]
    );
    let after = t::applied(&active, &out);
    let record = State::from_bytes(&after).unwrap();
    assert_eq!(record.authorizations, [(good.sha256(), false)]);
    let [message] = &out.outbound_intents[..] else {
        panic!()
    };
    assert_eq!(addr(message.destination).0, BOOK);
    let bytes = tee_market_api::codec::body_bytes(&message.body).unwrap();
    let referral = SandboxReferral::from_canonical(bytes).unwrap();
    assert_eq!(referral.to_canonical(), bytes);
    assert_eq!(referral.ends_at, record.ends_at);
    let repeated = authorize_call(
        order,
        &after,
        buyer,
        &delivery,
        &good,
        &sk(30),
        SANDBOX_REFERRAL_FUNDING,
    );
    assert_eq!(repeated.status_code, 0);
    assert_eq!(t::applied(&after, &repeated), after);
    assert!(
        repeated.event_intents.is_empty()
            && repeated.outbound_intents.is_empty()
            && repeated.callback_intents.is_empty()
    );
}

#[test]
fn discovery_alone_indexes_the_package_through_the_lifetime_of_an_order() {
    let init = init_bytes(&terms());
    let created = deploy(&init, pk(1), pk(1), &sbc3::order_salt(&NONCE), R + FEES);
    let order = order_of(&init);
    let account = addr(order).0.to_vec();
    let discovery = &created.event_intents[0];
    assert_eq!(
        t::joined_numbered(&created.event_intents, "tee.sandbox.terms", "data"),
        terms().to_canonical()
    );
    let name = "tee.sandbox.order_created";
    assert_eq!(discovery.event_name, name);
    assert_eq!(
        discovery.event_class,
        u64::from_le_bytes(blake3(name.as_bytes())[..8].try_into().unwrap())
    );
    assert_eq!(discovery.topics, [account.clone(), PACKAGE.to_vec()]);
    let pending = t::state(&created);
    let c = Seller::new(SELLER);
    let out = deliver_as(&c, order, &pending, c.body(order, &c.opening(order)));
    let active = t::applied(&pending, &out);
    let (_, _, body) = successor(&c, order, 1, sha256(&c.opening(order)), 0x42);
    let rekeyed = rekey_call(order, &active, wallet(SELLER), body.clone(), T0 + 20);
    assert_eq!(rekeyed.status_code, 0);
    let changed = t::applied(&active, &rekeyed);
    let close_out = close(order, &changed, wallet(1), T0 + 30);
    let closed = t::applied(&changed, &close_out);
    unchanged(
        &rekey_call(order, &closed, wallet(SELLER), body, T0 + 31),
        status::CLOSED,
    );
    let sweep = sweep_call(order, &closed, wallet(1), SWEEP_COST + 19);
    for output in [out, rekeyed, close_out, sweep] {
        assert_eq!(output.status_code, 0);
        assert!(!output.event_intents.is_empty());
        for emitted in output.event_intents {
            assert_eq!(emitted.topics.as_slice(), std::slice::from_ref(&account));
        }
    }
}

#[test]
fn closing_on_day_two_returns_only_the_remaining_balance_once() {
    let mut params = terms();
    params.seconds = 30 * 24 * 60 * 60;
    let rent = u128::from(params.seconds) * 5;
    let init = init_bytes(&params);
    let order = order_of(&init);
    let balance = rent + FEES;
    let pending = t::state(&deploy(
        &init,
        pk(1),
        pk(1),
        &sbc3::order_salt(&NONCE),
        balance,
    ));
    let c = Seller::new(SELLER);
    let mut m = c.session(order);
    m.terms_sha256 = params.sha256();
    let opening = Delivery {
        manifest: m,
        attestation_challenge: [1; 32],
        evidence_sha256: [2; 32],
    }
    .to_canonical();
    let delivery = invoke(
        order,
        &pending,
        wallet(SELLER),
        method::STREAM_INVOICE,
        c.body(order, &opening),
        T0 + 10,
        balance,
    );
    assert_eq!(delivery.status_code, 0);
    assert!(delivery.outbound_intents.is_empty());
    let active = t::applied(&pending, &delivery);
    let day_two = T0 + 86400;
    let customer = wallet(1);
    for (state, delivered) in [(&active, true), (&pending, false)] {
        let finish = |s: &[u8], b| {
            invoke(
                order,
                s,
                customer,
                id(SANDBOX_CLOSE),
                common::abi_bytes(b"{}"),
                day_two,
                b,
            )
        };
        let done = finish(state, balance);
        let earned = if delivered {
            u128::from(day_two - T0 - 10) * 5
        } else {
            0
        };
        let routes = if delivered { 2 } else { 1 };
        assert_eq!(done.status_code, 0);
        if delivered {
            assert_eq!(addr(done.outbound_intents[0].destination).0, wallet(SELLER));
            assert_eq!(done.outbound_intents[0].extra[0].amount, earned);
        }
        let back = done.outbound_intents.last().unwrap();
        assert_eq!(addr(back.destination).0, customer);
        assert_eq!(back.extra[0].amount, balance - earned - routes * SWEEP_COST);
        assert_eq!(
            t::field(&done.event_intents[0], "rent_refund"),
            Some(rent - earned)
        );
        let closed = t::applied(state, &done);
        assert_eq!(State::from_bytes(&closed).unwrap().phase, CLOSED_PHASE);
        let again = finish(&closed, 0);
        assert_eq!(again.status_code, status::CLOSED);
        assert!(again.outbound_intents.is_empty() && again.event_intents.is_empty());
        let credit = 5_000_000_000;
        let mut call = Call::new(
            order,
            Caller::Internal(t::at(9)),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            day_two + 1,
        );
        call.value = vec![(SHELL_CURRENCY_ID, credit)];
        call.balance = call.value.clone();
        let receive = t::call::<SandboxOrder>(&closed, call);
        assert_eq!(receive.status_code, 0);
        assert_eq!(t::applied(&closed, &receive), closed);
        let sweep = invoke(
            order,
            &closed,
            customer,
            id("sandbox.sweep"),
            common::abi_bytes(b"{}"),
            day_two + 2,
            credit,
        );
        assert_swept(&sweep, &closed, credit - SWEEP_COST);
    }
}

#[test]
fn the_next_session_cannot_change_a_lease_or_skip_a_generation() {
    let (order, active, seller) = delivered();
    let digest = sha256(&seller.opening(order));
    let (first, _, body) = successor(&seller, order, 1, digest, 0x51);
    let send = |state: &[u8], wire| rekey_call(order, state, wallet(SELLER), wire, T0 + 20);
    let committed = send(&active, body.clone());
    let after = t::applied(&active, &committed);
    let same = send(&after, body);
    assert_eq!(same.status_code, 0);
    assert_eq!(t::applied(&after, &same), after);
    assert!(same.event_intents.is_empty() && same.outbound_intents.is_empty());
    for (generation, previous, spki) in [
        (1, digest, 0x52),
        (3, first.sha256(), 0x53),
        (2, digest, 0x54),
    ] {
        let (_, _, wrong) = successor(&seller, order, generation, previous, spki);
        unchanged(&send(&after, wrong), status::CLOSED);
    }
    let (_, _, next) = successor(&seller, order, 2, first.sha256(), 0x55);
    let final_state = t::applied(&after, &send(&after, next));
    assert_eq!(
        State::from_bytes(&final_state).unwrap().current_generation,
        2
    );
}
