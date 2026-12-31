//! TEE_Market.md K1, GOSH Sandbox §5: every address an order compares is compared whole. The right address
//! with one wrong half, and an external message, are refused without an effect.
use super::*;
use common::testing::{foreign_callers, halves};

const COST: u128 = SANDBOX_RELEASE_DAUGHTER_FUNDING;

fn unchanged(out: &MessageOutput, code: u32, what: &str) {
    assert_eq!(out.status_code, code, "{what}: {out:?}");
    assert!(out.state_update.is_none(), "{what}");
    assert!(
        out.outbound_intents.is_empty() && out.event_intents.is_empty(),
        "{what}"
    );
}

#[test]
fn every_method_of_an_order_takes_only_the_whole_address_of_its_caller() {
    let abi = common::abi_bytes;
    let (order, pending) = created();
    let (_, active, seller) = delivered();
    let (covered, bought, delivery) = covered_delivery();
    let opening = seller.opening(order);
    let rekey = successor(&seller, order, 1, sha256(&opening), 0x51).2;
    let authorize = authorization(
        covered,
        wallet(BUYER),
        &delivery,
        &covered_order(covered, &delivery),
        &sk(30),
        COST,
    );
    let closed = t::applied(&pending, &close(order, &pending, wallet(1), T0 + 1));
    let call = |right: [u8; 64], method, body| {
        let mut c = Call::new(
            order,
            Caller::Internal(avm(Address(right))),
            method,
            body,
            T0 + 20,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
        c
    };
    let customer = wallet(1);
    let cases = [
        (
            "delivery",
            &pending,
            call(
                wallet(SELLER),
                method::STREAM_INVOICE,
                seller.body(order, &opening),
            ),
        ),
        (
            "close",
            &pending,
            call(customer, id(SANDBOX_CLOSE), abi(b"{}")),
        ),
        (
            "sweep",
            &closed,
            call(customer, id(SANDBOX_SWEEP), abi(b"{}")),
        ),
        (
            "rekey",
            &active,
            call(wallet(SELLER), id(SANDBOX_REKEY), rekey),
        ),
        ("authorize", &bought, authorize),
    ];
    for (what, state, good) in cases {
        let Caller::Internal(right) = good.from else {
            panic!("{what}: a wallet calls it")
        };
        for from in foreign_callers(right) {
            let bad = Call {
                from,
                ..good.clone()
            };
            unchanged(
                &t::call::<SandboxOrder>(state, bad),
                status::UNAUTHORIZED,
                what,
            );
        }
        let out = t::call::<SandboxOrder>(state, good);
        assert_eq!(out.status_code, 0, "{what}: {out:?}");
    }
}

#[test]
fn every_address_in_a_signed_record_of_an_order_is_compared_whole() {
    let (order, pending) = created();
    let me = addr(order);
    let seller = Seller::new(SELLER);
    let deliver = |lease: [u8; 64], seller_wallet: [u8; 64]| {
        let opening = Delivery {
            manifest: Session {
                lease,
                seller_wallet,
                ..seller.session(order)
            },
            attestation_challenge: [1; 32],
            evidence_sha256: [2; 32],
        }
        .to_canonical();
        deliver_as(&seller, order, &pending, seller.body(order, &opening))
    };
    let selected = wallet(SELLER);
    for wrong in halves(me) {
        unchanged(
            &deliver(wrong.0, selected),
            status::BAD_CERT,
            "delivery: lease",
        );
    }
    for wrong in halves(Address(selected)) {
        unchanged(
            &deliver(me.0, wrong.0),
            status::BAD_CERT,
            "delivery: seller_wallet",
        );
    }
    assert_eq!(deliver(me.0, selected).status_code, 0);

    let (_, active, _) = delivered();
    let committed = Delivery::from_canonical(&seller.opening(order)).unwrap();
    let (record, session, good) = successor(&seller, order, 1, committed.sha256(), 0x51);
    for wrong in halves(me) {
        let record = Rekey {
            lease: wrong.0,
            ..record
        };
        let body = rekey_body(&committed, &record, &session, &sk(30));
        unchanged(
            &rekey_call(order, &active, selected, body, T0 + 20),
            status::MALFORMED,
            "rekey: lease",
        );
    }
    assert_eq!(
        rekey_call(order, &active, selected, good, T0 + 20).status_code,
        0
    );

    let (order, bought, delivery) = covered_delivery();
    let good = covered_order(order, &delivery);
    let buyer = wallet(BUYER);
    let send = |o: &CoveredOrder| {
        authorize_call(
            order,
            &bought,
            buyer,
            &delivery,
            o,
            &sk(30),
            SANDBOX_REFERRAL_FUNDING,
        )
    };
    for wrong in halves(addr(order)) {
        let lease = CoveredOrder {
            lease: wrong.0,
            ..good.clone()
        };
        unchanged(&send(&lease), status::MALFORMED, "authorize: lease");
    }
    for wrong in halves(Address(buyer)) {
        let wallet = CoveredOrder {
            buyer_wallet: wrong.0,
            ..good.clone()
        };
        unchanged(&send(&wallet), status::MALFORMED, "authorize: buyer_wallet");
    }
    assert_eq!(send(&good).status_code, 0);
}

/// GOSH Sandbox §1: an operational init runs only at the address that its own init derives.
#[test]
fn an_order_starts_only_at_its_whole_derived_address() {
    let init = init_bytes(&terms());
    let right = order_of(&init);
    let deploy = |to: AccountAddress| {
        let body = t::envelope(PACKAGE, pk(1), &sbc3::order_salt(&NONCE), &init);
        let mut c = Call::new(to, Caller::External(pk(1)), 0, body, T0);
        c.balance = vec![(SHELL_CURRENCY_ID, R + FEES)];
        t::init::<HistoricalOrderFixture>(c)
    };
    for wrong in halves(addr(right)) {
        unchanged(&deploy(avm(wrong)), status::UNAUTHORIZED, "init");
    }
    assert_eq!(deploy(right).status_code, 0);
}
