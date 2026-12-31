//! S2, S4 and S5 at their edges: when an invoice or a refusal is still settled, and what the
//! final close and the Book's late returns give to each party. Expected values come from the
//! rules, not from the stream.
use super::*;
use tee_market_api::ClosedEntry;

const MONEY: u128 = 50 * tee_market_api::FEE_UNIT;
const BACKING: u128 = 20 * tee_market_api::FEE_UNIT;
/// What a close keeps for `market.ended` and the notices to both wallets (S5, G6).
const NOTICES: u128 = NOTICE_ROUTES;

/// A deal whose buyer requested close at `NOW` and has not heard from the seller.
fn ending(handover_sent: bool) -> Vec<u8> {
    let mut s = deal(&open());
    s.terms.deal_money = MONEY;
    s.terms.handover_backing = BACKING;
    s.handover_sent = handover_sent;
    s.ends_at = NOW.into();
    raw(s)
}

fn final_close_with(balance: u128) -> Call {
    let mut c = from(at(STRANGER), method::STREAM_CLOSE, vec![], NOW + 1_201);
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c
}

/// An ordinary `receive` that brings `value` to a stream which then holds `balance`.
fn receive(who: AccountAddress, value: u128, balance: u128) -> Call {
    let body = tee_market_api::RECEIVE_BODY.to_vec();
    let mut c = from(who, method::RECEIVE, body, NOW + 1_210);
    c.value = vec![(SHELL_CURRENCY_ID, value)];
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c
}

/// The same money as a native callback whose handler is `receive`.
fn callback(who: AccountAddress, value: u128, status_code: u32) -> Call {
    let mut c = receive(who, value, BALANCE);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: at(STREAM),
        status_code,
    });
    c
}

/// The payouts to the buyer and to the seller, each at most one.
fn paid_to_both(out: &MessageOutput) -> (u128, u128) {
    let payouts = refund_payouts(out);
    let to = |who| {
        let of: Vec<_> = payouts.iter().filter(|p| p.0 == who).collect();
        assert!(of.len() <= 1);
        of.first().map_or(0, |p| p.1)
    };
    (to(buyer_at()), to(seller_at()))
}

/// What the outputs take from the balance when each is funded once (G6).
fn funding(out: &MessageOutput) -> u128 {
    out.outbound_intents
        .iter()
        .map(|o| {
            o.extra.iter().map(|v| v.amount).sum::<u128>()
                + if o.method_id == method::MARKET_ENDED {
                    END_ROUTE
                } else {
                    ROUTE
                }
        })
        .sum()
}

/// S4: a refusal has no registration, so it settles its number at a time at which an invoice
/// is no longer active. Only the statuses 3, 4 and 5 are refusals, and T section 12.3 gives them no
/// tokens: a refusal that counts some is a bad certificate.
#[test]
fn s4_a_refusal_of_every_status_counts_after_the_registration_expired() {
    let expired = 100_000;
    let state = open();
    let before = deal(&state);
    let paid = invoice(1, cert(1, 1, 70, 30, 20));
    assert_eq!(
        refused(
            &state,
            from(seller_at(), method::STREAM_INVOICE, paid, expired)
        ),
        status::NOT_ACTIVE
    );
    {
        let who = buyer_at();
        for certified in 0..=u8::MAX {
            let call = |cert| from(who, method::STREAM_REFUSAL, refusal(1, cert), expired);
            for (input, cached, output) in [(70, 30, 20), (70, 0, 0), (0, 0, 20)] {
                let counting = call(cert(1, certified, input, cached, output));
                assert_eq!(refused(&state, counting), status::BAD_CERT, "{certified}");
            }
            let c = call(cert(1, certified, 0, 0, 0));
            if !(3..=5).contains(&certified) {
                assert_eq!(refused(&state, c), status::BAD_CERT, "{certified}");
                continue;
            }
            let (after, out) = ok(&state, c);
            let [report] = out.outbound_intents.as_slice() else {
                panic!("one report")
            };
            assert_eq!(
                (report.destination, report.method_id),
                (common::avm(book()), method::MARKET_CLOSED)
            );
            assert!(report.extra.is_empty() && out.event_intents.is_empty());
            let reported = ClosedArgs::from_body(&report.body).unwrap();
            assert_eq!(
                (
                    reported.list.rows[0].n,
                    reported.list.rows[0]
                        .entry(&reported.rates, reported.amount)
                        .unwrap()
                ),
                (
                    1,
                    ClosedEntry {
                        status: certified,
                        code: 502,
                        input: 0,
                        cached: 0,
                        write_short: 0,
                        write_long: 0,
                        output: 0,
                        first_token_ms: 200,
                        generation_ms: 3_000,
                        amount: 0,
                    }
                )
            );
            // Its number and refusal totals change, but seller activity does not.
            let mut after = deal(&after);
            assert_eq!(after.closed_numbers(), [1]);
            (after.low, after.window) = (before.low, before.window);
            let mut expected = before.clone();
            expected.epoch = tee_market_api::EpochTotals {
                epoch: expired / 300,
                refused_n: 1,
                ..Default::default()
            };
            assert_eq!(after, expected);
        }
    }
}

#[test]
fn s4_a_refusal_is_settled_until_the_actual_final_close() {
    let requested_at = NOW + 500;
    let mut s = deal(&open());
    s.ends_at = requested_at.into();
    let state = raw(s);
    for time in [
        requested_at - 1,
        requested_at,
        requested_at + 1,
        NOW + 1_201,
    ] {
        let body = refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0));
        let c = from(buyer_at(), method::STREAM_REFUSAL, body, time);
        let (after, _) = ok(&state, c.clone());
        assert_eq!(deal(&after).closed_numbers(), [1], "{time}");
        assert_eq!(deal(&after).last_activity, u64::from(NOW));
        let (done, _) = ok(&state, final_close_with(BALANCE));
        assert_eq!(refused(&done, c), status::CLOSED, "{time}");
    }
}

#[test]
fn s2_an_invoice_needs_a_registration_that_outlives_its_time() {
    let now = u64::from(NOW);
    for (expires_at, active) in [(now - 1, false), (now, false), (now + 1, true)] {
        let body = invoice_args(1, cert(1, cert_status::ANSWER, 5, 0, 5), expires_at).to_body();
        let c = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        if active {
            assert_eq!(deal(&ok(&open(), c).0).closed_numbers(), [1]);
        } else {
            assert_eq!(
                refused(&open(), c),
                status::NOT_ACTIVE,
                "expires at {expires_at}"
            );
        }
    }
}

/// S5: without a handover the buyer's money goes back first, up to `deal_money`, then the
/// seller's unused backing, each after the one route of its own payout.
#[test]
fn s5_a_close_without_handover_returns_the_buyers_money_before_the_backing() {
    for (balance, buyer, seller) in [
        (NOTICES + ROUTE, 0, 0),
        (NOTICES + ROUTE + 1, 1, 0),
        (NOTICES + ROUTE + MONEY - 1, MONEY - 1, 0),
        (NOTICES + ROUTE + MONEY, MONEY, 0),
        (NOTICES + ROUTE + MONEY + ROUTE, MONEY, 0),
        (NOTICES + ROUTE + MONEY + ROUTE + 1, MONEY, 1),
        (
            NOTICES + ROUTE + MONEY + BACKING - 1,
            MONEY,
            BACKING - ROUTE - 1,
        ),
        (NOTICES + ROUTE + MONEY + BACKING, MONEY, BACKING - ROUTE),
    ] {
        let (after, out) = ok(&ending(false), final_close_with(balance));
        assert!(deal(&after).done);
        assert_eq!(paid_to_both(&out), (buyer, seller), "{balance}");
        assert!(funding(&out) <= balance, "{balance}");
    }
}

/// S5: the two caps hold over the final close and every later return together. The amounts of
/// each prefix are summed here from the payouts themselves.
#[test]
fn s5_the_close_and_every_late_return_stay_within_both_original_caps() {
    let own = common::avm(book());
    let close = final_close_with(NOTICES + ROUTE + MONEY - 300_000);
    let steps = [
        ("the final close", close, MONEY - 300_000, 0),
        (
            "a stranger's money",
            receive(at(STRANGER), 1_000_000, BALANCE),
            0,
            0,
        ),
        (
            "only the route of a payout",
            receive(own, ROUTE, BALANCE),
            0,
            0,
        ),
        ("a part", receive(own, 120_000 + ROUTE, BALANCE), 120_000, 0),
        ("a callback", callback(own, 5_000_000, 0), 0, 0),
        (
            "a refused call's money",
            callback(own, 5_000_000, 1_006),
            0,
            0,
        ),
        (
            "the rest of the buyer's money and a part of the backing",
            receive(own, 180_000 + ROUTE + 7_000_000 + ROUTE, BALANCE),
            180_000,
            7_000_000,
        ),
        (
            "the buyer's own money",
            receive(buyer_at(), 1_000_000, BALANCE),
            0,
            0,
        ),
        (
            "more than the stream still holds",
            receive(own, 9_000_000 + ROUTE, 2_000_000 + ROUTE),
            0,
            2_000_000,
        ),
        (
            "more than the rest",
            receive(own, BACKING + ROUTE, BALANCE),
            0,
            BACKING - 9_000_000,
        ),
        ("nothing is left", receive(own, 60_000_000, BALANCE), 0, 0),
    ];
    let mut state = ending(false);
    let (mut buyer, mut seller) = (0, 0);
    for (name, c, to_buyer, to_seller) in steps {
        let held = c.balance[0].1;
        let (after, out) = ok(&state, c);
        assert_eq!(paid_to_both(&out), (to_buyer, to_seller), "{name}");
        assert!(funding(&out) <= held, "{name}");
        let (first, second) = paid_to_both(&out);
        buyer += first;
        seller += second;
        assert!(buyer <= MONEY && seller <= BACKING, "{name}");
        assert!(seller == 0 || buyer == MONEY, "{name}");
        let left = deal(&after).remaining_allocations.unwrap();
        assert_eq!(
            (left.buyer, left.seller),
            (MONEY - buyer, BACKING - seller),
            "{name}"
        );
        // Between two returns a repeated close pays nothing and opens nothing.
        assert_eq!(refused(&after, final_close_with(BALANCE)), status::CLOSED);
        state = after;
    }
    assert_eq!((buyer, seller), (MONEY, BACKING));
}

/// S5: only an ordinary `receive` of the deal's own book, after the deal is done, is
/// allocated, and only what exceeds the route of its payout.
#[test]
fn s5_only_an_ordinary_return_of_the_book_to_a_done_deal_is_allocated() {
    let own = common::avm(book());
    let value = 1_000_000;
    for handover_sent in [false, true] {
        let closing = ending(handover_sent);
        let mut s = deal(&closing);
        s.ends_at = 0;
        let live = raw(s);
        // A close that can pay only the three end notices leaves both whole allocations open.
        let (done, out) = ok(&closing, final_close_with(NOTICE_ROUTES));
        assert_eq!(paid_to_both(&out), (0, 0));

        let mut attempts = vec![
            ("live", &live, receive(own, value, BALANCE)),
            ("closing", &closing, receive(own, value, BALANCE)),
            ("a callback", &done, callback(own, value, 0)),
            ("a refused call's money", &done, callback(own, value, 1_006)),
            ("no money", &done, receive(own, 0, BALANCE)),
            ("less than a route", &done, receive(own, ROUTE - 1, BALANCE)),
            ("only a route", &done, receive(own, ROUTE, BALANCE)),
            ("an empty stream", &done, receive(own, value, ROUTE)),
        ];
        for who in [at(STRANGER), buyer_at(), seller_at()] {
            attempts.push(("another sender", &done, receive(who, value, BALANCE)));
        }
        for (name, state, c) in attempts {
            let (after, out) = ok(state, c);
            assert_eq!(&after, state, "{name}");
            assert!(out.outbound_intents.is_empty(), "{name}");
        }
        let (_, out) = ok(&done, receive(own, ROUTE + 1, BALANCE));
        assert_eq!(paid_to_both(&out), (1, 0));
        assert_eq!(out.outbound_intents.len(), 1);
    }
}

/// G6: money that comes back to an open deal is only balance; the deal keeps no record of it.
#[test]
fn returned_money_leaves_no_record_in_an_open_deal() {
    let body = || tee_market_api::RECEIVE_BODY.to_vec();
    for (who, code) in [
        (seller_at(), None),
        (buyer_at(), None),
        (seller_at(), Some(1_006)),
    ] {
        let mut c = from(who, method::RECEIVE, body(), NOW);
        c.value = vec![(2, 77_777)];
        c.balance = vec![(2, BALANCE + 77_777)];
        c.callback = code.map(|status_code| CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: at(STREAM),
            status_code,
        });
        let (after, out) = ok(&open(), c);
        assert_eq!(after, open());
        assert!(out.outbound_intents.is_empty());
    }
}
