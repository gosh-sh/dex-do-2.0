//! Who ends an order and with what balance, a late delivery, and the bindings of a rekey.
use super::*;

fn unchanged(out: &MessageOutput, code: u32) {
    assert_eq!(out.status_code, code, "{out:?}");
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
}

/// GOSH Sandbox §5: the selected seller cancels neither a PENDING order nor an ACTIVE one before
/// its paid end, whatever its provisioning did; from the paid end it may close like anyone.
#[test]
fn the_selected_seller_cancels_no_order_of_its_customer() {
    let (order, pending) = created();
    for time in [T0 + 1, T0 + 100_000] {
        unchanged(
            &close(order, &pending, wallet(SELLER), time),
            status::UNAUTHORIZED,
        );
    }
    assert_eq!(close(order, &pending, wallet(1), T0 + 1).status_code, 0);
    let (order, active, _) = delivered();
    let end = T0 + 10 + 3_600;
    unchanged(
        &close(order, &active, wallet(SELLER), end - 1),
        status::UNAUTHORIZED,
    );
    let out = close(order, &active, wallet(SELLER), end);
    assert_eq!(out.status_code, 0);
    assert_eq!(addr(out.outbound_intents[0].destination).0, wallet(SELLER));
    assert_eq!(out.outbound_intents[0].extra, shell(R));
}

/// GOSH Sandbox §5: a cancellation covers the whole rent R after the fixed funding of its payment;
/// one unit less is `not_covered` and leaves the order PENDING.
#[test]
fn a_cancellation_covers_the_rent_after_its_payment_funding() {
    let (order, s) = created();
    let cancel = |balance| {
        let body = common::abi_bytes(b"{}");
        let method = id(SANDBOX_CLOSE);
        invoke(order, &s, wallet(1), method, body, T0 + 1, balance)
    };
    unchanged(&cancel(R + SWEEP_COST - 1), status::NOT_COVERED);
    let out = cancel(R + SWEEP_COST);
    assert_eq!(out.status_code, 0);
    let [pay] = &out.outbound_intents[..] else {
        panic!("one refund: {out:?}")
    };
    assert_eq!(addr(pay.destination).0, wallet(1));
    assert_eq!(pay.extra, shell(R));
}

/// GOSH Sandbox §5: an order has no delivery deadline; one delivered thirty days after its Init
/// starts then, runs its whole paid term and pays the rent.
#[test]
fn a_delivery_thirty_days_after_the_init_starts_the_whole_term() {
    let (order, s) = created();
    let late = T0 + 30 * 86_400;
    let c = Seller {
        expires_at: u64::from(late) + 1,
        issued_at: late.into(),
        stamped_at: late.into(),
        ..Seller::new(SELLER)
    };
    let body = c.body(order, &c.opening(order));
    let from = wallet(SELLER);
    let method = method::STREAM_INVOICE;
    let out = invoke(order, &s, from, method, body, late, R + FEES);
    assert_eq!(out.status_code, 0, "{out:?}");
    let active = State::from_bytes(&t::applied(&s, &out)).unwrap();
    assert_eq!(active.phase, ACTIVE);
    assert_eq!(active.starts_at, u64::from(late));
    assert_eq!(active.ends_at, u64::from(late) + 3_600);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(active.rent, R);
}

/// GOSH Sandbox §§4-5: a delivery of one order neither delivers nor pays from another order of the
/// same customer, seller and Terms.
#[test]
fn a_delivery_of_one_order_takes_nothing_from_another() {
    let (order, s) = created();
    let init = init_bytes(&terms());
    let nonce = [0x56; 32];
    let address = sbc3::order_address(&PACKAGE, &pk(1), &nonce, &blake3(&init));
    let other = avm(Address(address));
    let mut c = Call::new(
        other,
        Caller::External(pk(1)),
        0,
        t::envelope(PACKAGE, pk(1), &sbc3::order_salt(&nonce), &init),
        T0,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
    let second = t::state(&t::init::<HistoricalOrderFixture>(c));
    let seller = Seller::new(SELLER);
    let body = seller.body(order, &seller.opening(order));
    // The other order's certificate over this order's Delivery changes nothing either.
    let mixed = seller.body(other, &seller.opening(order));
    for foreign in [body.clone(), mixed] {
        unchanged(
            &deliver_as(&seller, other, &second, foreign),
            status::BAD_CERT,
        );
    }
    let paid = deliver_as(&seller, order, &s, body);
    assert!(paid.outbound_intents.is_empty());
    assert_eq!(State::from_bytes(&t::state(&paid)).unwrap().rent, R);
    let own = seller.body(other, &seller.opening(other));
    let paid = deliver_as(&seller, other, &second, own);
    assert!(paid.outbound_intents.is_empty());
    assert_eq!(State::from_bytes(&t::state(&paid)).unwrap().rent, R);
}

/// Extensions X12: a rekey correctly signed by the accounting key is `malformed` when its record
/// names another network, lease or Delivery, or another Session than the one it opens.
#[test]
fn a_rekey_record_binds_its_network_lease_delivery_and_session() {
    let (order, s, c) = delivered();
    let from = wallet(c.seller);
    let delivery = Delivery::from_canonical(&c.opening(order)).unwrap();
    let (record, session, body) = successor(&c, order, 1, delivery.sha256(), 0x51);
    assert_eq!(rekey_call(order, &s, from, body, T0 + 20).status_code, 0);
    let mut foreign = record.lease;
    foreign[63] ^= 1;
    for changed in [
        Rekey {
            network: [0x12; 32],
            ..record
        },
        Rekey {
            lease: foreign,
            ..record
        },
        Rekey {
            delivery_sha256: [0x13; 32],
            ..record
        },
        Rekey {
            session_sha256: [0x14; 32],
            ..record
        },
    ] {
        let body = rekey_body(&delivery, &changed, &session, &sk(30));
        unchanged(
            &rekey_call(order, &s, from, body, T0 + 20),
            status::MALFORMED,
        );
    }
}

/// Extensions X12, Interfaces §4.4: a successor Session keeps every member of the original but its
/// Boot, SPKI and endpoint, and its endpoint is the 66 bytes of an address box in lowercase hex.
#[test]
fn a_rekey_session_keeps_the_committed_members() {
    let (order, s, c) = delivered();
    let from = wallet(c.seller);
    let delivery = Delivery::from_canonical(&c.opening(order)).unwrap();
    let (record, session, good) = successor(&c, order, 1, delivery.sha256(), 0x51);
    let changes: [&dyn Fn(&mut Session); 8] = [
        &|s| s.terms_sha256 = [0x21; 32],
        &|s| s.assignment_sha256 = [0x22; 32],
        &|s| s.profile.vcpu += 1,
        &|s| s.seller_wallet = wallet(9),
        &|s| s.parent_identity_sha256 = [0x23; 32],
        &|s| s.daughter_release = [0x24; 32],
        &|s| s.observed_resources.ram_mib += 1,
        &|s| s.artifacts.runsc_sha256 = [0x25; 32],
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = session.clone();
        change(&mut other);
        assert_ne!(other, session);
        let record = Rekey {
            session_sha256: other.sha256(),
            ..record
        };
        let body = rekey_body(&delivery, &record, &other, &sk(30));
        let out = rekey_call(order, &s, from, body, T0 + 20);
        assert_eq!(out.status_code, status::MALFORMED, "{i}");
        unchanged(&out, status::MALFORMED);
    }
    let text = String::from_utf8(good[4..].to_vec()).unwrap();
    let endpoint = hex(&session.endpoint);
    for wrong in [hex(&[0xab; 65]), hex(&[0xab; 67]), "AB".repeat(66)] {
        let bad = text.replace(&endpoint, &wrong);
        assert_ne!(bad, text);
        let body = common::abi_bytes(bad.as_bytes());
        unchanged(
            &rekey_call(order, &s, from, body, T0 + 20),
            status::MALFORMED,
        );
    }
    assert_eq!(rekey_call(order, &s, from, good, T0 + 20).status_code, 0);
}

/// Extensions X12: a rekey is no new rent and no activation: the phase, the term and the rent stay.
#[test]
fn a_rekey_keeps_the_phase_the_term_and_the_rent() {
    let (order, s, c) = delivered();
    let digest = sha256(&c.opening(order));
    let (_, _, body) = successor(&c, order, 1, digest, 0x51);
    let out = rekey_call(order, &s, wallet(c.seller), body, T0 + 500);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    let [before, after] = [&s, &t::applied(&s, &out)].map(|s| State::from_bytes(s).unwrap());
    assert_eq!(after.current_generation, 1);
    let kept = |s: &State| (s.phase, s.starts_at, s.ends_at, s.seconds, s.rent);
    let start = u64::from(T0) + 10;
    assert_eq!(kept(&before), (ACTIVE, start, start + 3_600, 3_600, R));
    assert_eq!(kept(&after), kept(&before));
}
