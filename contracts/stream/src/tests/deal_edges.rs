//! TEE_Market.md S1 to S7, S10: one deal at the edges of its times, its request numbers and its money, with
//! each party by name. Times and amounts are counted here from the rules.
use super::*;
use tee_market_api::EpochTotals;

/// G6: an ordinary output reserves native receiver FUEL and delivery.
const SEND: u128 = ROUTE;
/// One timeout measured from the last accepted seller action.
const TIMEOUT: u32 = 1_200;

fn book_at() -> AccountAddress {
    common::avm(book())
}

fn close(who: AccountAddress, time: u32) -> Call {
    from(who, method::STREAM_CLOSE, Vec::new(), time)
}

fn answer(n: u64, time: u32) -> Call {
    let body = invoice(n, cert(n, cert_status::ANSWER, 600, 200, 90));
    from(seller_at(), method::STREAM_INVOICE, body, time)
}

fn no_answer(n: u64, time: u32) -> Call {
    let body = refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0));
    from(buyer_at(), method::STREAM_REFUSAL, body, time)
}

fn handover(time: u32) -> Call {
    let tag = b"tee-market/v1/handover\0";
    let body = handover_body(a(STREAM), tag, &[7; 32], &[8; 16], &miner());
    from(seller_at(), method::STREAM_HANDOVER, body, time)
}

fn money(value: u128, time: u32) -> Call {
    let mut c = from(book_at(), method::STREAM_FUND, fund_body(), time);
    c.value = vec![(2, value)];
    c
}

fn received(who: AccountAddress, body: &[u8], time: u32) -> Call {
    let mut c = from(who, method::RECEIVE, body.to_vec(), time);
    c.value = vec![(2, 1_000_000)];
    c
}

/// The close-request event records the request time, not the end of the deal.
fn closing(state: &[u8], call: Call) -> (Vec<u8>, u128) {
    let (next, out) = ok(state, call);
    let [e] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(e.event_name, "tee.stream.closing");
    assert!(testing::field(e, "reason").is_none());
    (next, testing::field(e, "requested_at").unwrap())
}

/// S5: only authenticated seller activity refreshes the timeout; buyer refusal,
/// funding and arbitrary receives do not. Expired close settles in one call.
#[test]
fn a_stranger_closes_only_after_the_timeout_of_the_last_seller_act() {
    let t = NOW + 100;
    let stranger = || at(STRANGER);
    for (act, last) in [
        (money(5, t), NOW),
        (answer(1, t), t),
        (no_answer(1, t), NOW),
        (handover(t), t),
        (
            received(stranger(), &tee_market_api::RECEIVE_BODY, NOW + TIMEOUT - 1),
            NOW,
        ),
    ] {
        let method = act.method;
        let (s, out) = ok(&open(), act);
        assert_eq!(deal(&s).last_activity, u64::from(last), "{method:x}");
        if method == method::RECEIVE {
            assert_eq!(s, open());
            assert_eq!(out.event_intents.len(), 1);
            assert_eq!(out.event_intents[0].event_name, "tee.stream.topped_up");
        }
        assert_eq!(
            refused(&s, close(stranger(), last + TIMEOUT)),
            status::NOT_EXPIRED
        );
        let end = last + TIMEOUT + 1;
        let (s, out) = ok(&s, close(stranger(), end));
        assert!(deal(&s).done);
        assert_eq!(
            out.outbound_intents
                .iter()
                .filter(|o| o.method_id == method::MARKET_ENDED)
                .count(),
            1
        );
        assert_eq!(bounced(&s, money(SEND + 7, end + 1)), SEND + 7);
        assert_eq!(refused(&s, answer(2, end + 1)), status::CLOSED);
        assert_eq!(refused(&s, no_answer(2, end + 1)), status::CLOSED);
        assert_eq!(refused(&s, handover(end + 1)), status::CLOSED);
    }
}

/// S5: only the buyer may request close before seller inactivity expires.
#[test]
fn only_the_buyer_requests_close_before_the_seller_timeout() {
    let (closing_state, requested_at) = closing(&open(), close(buyer_at(), NOW));
    assert_eq!(requested_at, u128::from(NOW));
    for who in [seller_at(), at(STRANGER), book_at()] {
        for t in [NOW, NOW + TIMEOUT] {
            assert_eq!(refused(&open(), close(who, t)), status::NOT_EXPIRED);
            assert_eq!(refused(&closing_state, close(who, t)), status::NOT_EXPIRED);
        }
    }
    for who in [buyer_at(), seller_at(), at(STRANGER), book_at()] {
        let (ended, _) = ok(&open(), close(who, NOW + TIMEOUT + 1));
        assert!(deal(&ended).done);
    }
}

/// The retired close-reason bytes must not be accepted under the new ABI,
/// regardless of caller or whether seller inactivity already expired.
#[test]
fn the_legacy_close_reason_payload_is_malformed() {
    for who in [buyer_at(), seller_at(), at(STRANGER)] {
        for reason in [0, 1, 2, 255] {
            for t in [NOW, NOW + TIMEOUT + 1] {
                let c = from(who, method::STREAM_CLOSE, vec![reason], t);
                assert_eq!(refused(&open(), c), status::MALFORMED, "reason {reason}");
            }
        }
    }
}

#[test]
fn no_close_request_refreshes_the_seller_timeout() {
    let t = NOW + 100;
    assert_eq!(refused(&open(), close(seller_at(), t)), status::NOT_EXPIRED);
    let (s, requested) = closing(&open(), close(buyer_at(), t));
    assert_eq!(requested, u128::from(t));
    assert_eq!(deal(&s).last_activity, u64::from(NOW));
    for who in [buyer_at(), seller_at(), at(STRANGER)] {
        assert_eq!(refused(&s, close(who, NOW + TIMEOUT)), status::NOT_EXPIRED);
        let (ended, _) = ok(&s, close(who, NOW + TIMEOUT + 1));
        assert!(deal(&ended).done);
    }
}

/// S2, S4, S5: each request number settles once inside the window of 1,024, until the deal is actually done.
#[test]
fn a_request_number_settles_once_until_the_deal_is_done() {
    let mut s = open();
    for n in [1, 2, 3, 5] {
        s = ok(&s, answer(n, NOW)).0;
    }
    let (mut s, ends_at) = closing(&s, close(buyer_at(), NOW));
    let end = NOW + TIMEOUT;
    assert_eq!(ends_at, u128::from(NOW));
    for (n, done) in [
        (6, true),
        (6, false),
        (4, true),
        (5, false),
        (2_000, true),
        (977, true),
        (976, false),
    ] {
        if done {
            s = ok(&s, answer(n, NOW)).0;
        } else {
            assert_eq!(refused(&s, answer(n, NOW)), status::CLOSED, "{n}");
        }
    }
    let mut of_the_buyer = answer(2_001, NOW);
    of_the_buyer.from = Caller::Internal(buyer_at());
    assert_eq!(refused(&s, of_the_buyer), status::UNAUTHORIZED);
    let mut waiting = deal(&s);
    waiting.handover_sent = false;
    let waiting = raw(waiting);
    let mut ended = deal(&s);
    ended.done = true;
    let ended = raw(ended);
    for call in [answer as fn(u64, u32) -> Call, no_answer] {
        ok(&s, call(2_001, end - 1));
        ok(&s, call(2_001, end));
        ok(&s, call(2_001, end + 1));
        for (state, time) in [(&waiting, NOW), (&ended, NOW)] {
            assert_eq!(refused(state, call(2_001, time)), status::CLOSED);
        }
    }
    // S4: a stranger refuses nothing, and a refused number takes no invoice and moves no money.
    let mut of_a_stranger = no_answer(2_001, NOW);
    of_a_stranger.from = Caller::Internal(at(STRANGER));
    assert_eq!(refused(&s, of_a_stranger), status::UNAUTHORIZED);
    let of_the_seller = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(2_001, cert(2_001, cert_status::REFUSED, 0, 0, 0)),
        NOW + 5,
    );
    let (next, out) = ok(&s, of_the_seller);
    let [report] = &out.outbound_intents[..] else {
        panic!("one report: {out:?}")
    };
    assert_eq!(report.method_id, method::MARKET_CLOSED);
    assert!(report.extra.is_empty());
    let report = ClosedArgs::from_body(&report.body).unwrap();
    assert_eq!((report.list.rows[0].n, report.amount), (2_001, 0));
    assert_eq!(report.rates, terms().seller.rates);
    assert_eq!(deal(&next).last_activity, u64::from(NOW + 5));
    assert_eq!(refused(&next, answer(2_001, NOW + 5)), status::CLOSED);
    assert_eq!(refused(&next, no_answer(2_001, NOW + 5)), status::CLOSED);
}

/// S1, S5: the seller may send the endpoint until the deal actually ends; thereafter it takes nothing more.
#[test]
fn a_deal_that_ended_with_paid_work_answers_every_call_as_closed() {
    let (paid, _) = ok(&open(), answer(1, NOW));
    let (s, _) = closing(&paid, close(buyer_at(), NOW));
    let end = NOW + TIMEOUT;
    ok(&s, handover(end));
    ok(&s, handover(end + 1));
    let mut of_the_buyer = handover(end);
    of_the_buyer.from = Caller::Internal(buyer_at());
    assert_eq!(refused(&s, of_the_buyer), status::UNAUTHORIZED);

    let (s, out) = ok(&s, close(at(STRANGER), end + 1));
    assert_eq!(
        reports(&out),
        [totals_of(&[(600, 200, 90)], 0, 3)].map(report_of)
    );
    for who in [buyer_at(), seller_at(), at(STRANGER)] {
        assert_eq!(refused(&s, close(who, end + 2)), status::CLOSED);
    }
    assert_eq!(refused(&s, answer(2, end + 2)), status::CLOSED);
    assert_eq!(refused(&s, handover(end + 2)), status::CLOSED);
    assert_eq!(bounced(&s, money(SEND + 9, end + 2)), SEND + 9);
}

fn report_of(totals: EpochTotals) -> PaidArgs {
    PaidArgs {
        model_hash: MODEL,
        model_name: terms().model_name,
        flags: 0,
        totals,
        provider_id: sha256(&terms().seller.provider),
    }
}

/// S1: the handover returns the backing only when the balance covers it and its route; the seller sends it
/// again once the money is there.
#[test]
fn a_handover_that_the_balance_does_not_cover_waits_for_the_money() {
    let mut waiting = deal(&open());
    waiting.handover_sent = false;
    let waiting = raw(waiting);
    let backing = terms().handover_backing;
    let with = |balance| {
        let mut c = handover(NOW);
        c.balance = vec![(2, balance)];
        c
    };
    assert_eq!(refused(&waiting, with(backing - 1)), status::NOT_COVERED);
    let top_up = received(at(STRANGER), &tee_market_api::RECEIVE_BODY, NOW);
    let (s, _) = ok(&waiting, top_up);
    assert_eq!(s, waiting);
    let (s, out) = ok(&s, with(backing));
    assert!(deal(&s).handover_sent);
    assert_eq!(refund_payouts(&out), [(seller_at(), backing - SEND)]);
}

/// S1: a signature over other bytes is no handover.
#[test]
fn a_handover_with_one_changed_byte_is_refused() {
    let mut waiting = deal(&open());
    waiting.handover_sent = false;
    for (field, byte) in [("ciphertext", "08"), ("enc", "07")] {
        let mut c = handover(NOW);
        let text = String::from_utf8(c.body[4..].to_vec()).unwrap();
        let begin = format!("\"{field}\":\"");
        let changed = text.replace(&format!("{begin}{byte}"), &format!("{begin}09"));
        assert_ne!(text, changed);
        c.body = common::abi_bytes(changed.as_bytes());
        assert_eq!(refused(&raw(waiting.clone()), c), status::BAD_HANDOVER);
    }
}

/// S3: an invoice leaves the deal the money of its final close, five outputs, and of its own report.
#[test]
fn a_free_request_settles_only_when_its_report_is_covered() {
    let free = |balance| {
        let body = invoice(1, cert(1, cert_status::ANSWER, 0, 0, 0));
        let mut c = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        c.balance = vec![(2, balance)];
        c
    };
    assert_eq!(
        refused(&open(), free(economics::invoice_keep() + SEND - 1)),
        status::NOT_COVERED
    );
    let (s, out) = ok(&open(), free(economics::invoice_keep() + SEND));
    let [report] = &out.outbound_intents[..] else {
        panic!("one report: {out:?}")
    };
    assert!(report.extra.is_empty());
    assert_eq!(ClosedArgs::from_body(&report.body).unwrap().amount, 0);
    assert!(deal(&s).is_closed(1));
}

/// S5: after a handover the first unit above the notices and one payout goes to the buyer, none to the seller.
#[test]
fn the_first_unit_of_the_rest_goes_to_the_buyer_after_a_handover() {
    let mut s = deal(&open());
    s.ends_at = NOW.into();
    let s = raw(s);
    assert!(refund_payouts(&done_close(&s, NOTICE_ROUTES + PAYOUT_FEE)).is_empty());
    for rest in [1, 2] {
        let out = done_close(&s, NOTICE_ROUTES + PAYOUT_FEE + rest);
        assert_eq!(refund_payouts(&out), [(buyer_at(), rest)]);
    }
}

/// S10: the work of an epoch leaves once, with the first accepted call of a later epoch or with the end.
#[test]
fn s10_each_epoch_with_paid_work_is_reported_once() {
    const TOKENS: (u32, u32, u32) = (600, 200, 90);
    let start = |epoch, time: u32| {
        let mut s = deal(&open());
        s.epoch.epoch = epoch;
        s.last_activity = time.into();
        raw(s)
    };
    // One handover in the later epoch, and an end after an epoch without a payment.
    let mut s = deal(&start(2, 800));
    s.ends_at = 800;
    let mut s = raw(s);
    for (call, sent) in [
        (answer(1, 899), None),
        (answer(2, 899), None),
        (no_answer(3, 899), None),
        (answer(4, 900), Some(totals_of(&[TOKENS; 2], 1, 2))),
        (handover(1_200), Some(totals_of(&[TOKENS], 0, 3))),
        (close(at(STRANGER), 1_200 + TIMEOUT + 1), None),
    ] {
        let (next, out) = ok(&s, call);
        assert_eq!(reports(&out), Vec::from_iter(sent.map(report_of)));
        s = next;
    }
    assert!(deal(&s).done);
    // Two boundaries in a row, epochs of two and of ten invoices, and the end after a paid one.
    let mut s = start(4, 1_200);
    let mut calls: Vec<_> = [1_201, 1_499, 1_500, 1_799].map(|t| (t, None)).to_vec();
    calls[2].1 = Some(totals_of(&[TOKENS; 2], 0, 4));
    calls.extend((1_800..1_810).map(|t| (t, None)));
    calls[4].1 = Some(totals_of(&[TOKENS; 2], 0, 5));
    calls.push((2_100, Some(totals_of(&[TOKENS; 10], 0, 6))));
    for (n, (time, sent)) in (1..).zip(calls) {
        let (next, out) = ok(&s, answer(n, time));
        let sent = Vec::from_iter(sent.map(report_of));
        assert_eq!(reports(&out), sent, "at {time}");
        s = next;
    }
    let (s, _) = closing(&s, close(buyer_at(), 2_101));
    let (_, out) = ok(&s, close(at(STRANGER), 2_100 + TIMEOUT + 1));
    assert_eq!(reports(&out), [report_of(totals_of(&[TOKENS], 0, 7))]);
}

/// K1 and S7: each call of a deal by its Book, its seller, its buyer and a stranger.
#[test]
fn each_call_is_taken_from_its_own_parties_only() {
    let parties = [book_at(), seller_at(), buyer_at(), at(STRANGER)];
    let top_up = received(at(STRANGER), &tee_market_api::RECEIVE_BODY, NOW);
    for (call, taken) in [
        (money(5, NOW), [true, false, false, false]),
        (handover(NOW), [false, true, false, false]),
        (answer(1, NOW), [false, true, false, false]),
        (no_answer(1, NOW), [false, false, true, false]),
        (top_up, [true; 4]),
    ] {
        for (who, taken) in parties.into_iter().zip(taken) {
            let mut c = call.clone();
            c.from = Caller::Internal(who);
            if taken {
                ok(&open(), c);
            } else {
                assert_eq!(refused(&open(), c), status::UNAUTHORIZED);
            }
        }
    }
}

/// G12: a body with a value less, a value more or one of a wrong width is no call.
#[test]
fn a_body_of_another_form_is_malformed_at_every_call() {
    let state = open();
    let closing_call = close(buyer_at(), NOW);
    for (call, last) in [
        (money(5, NOW), 64),
        (answer(1, NOW), 177),
        (no_answer(1, NOW), 177),
    ] {
        ok(&state, call.clone());
        let args = call.body[4..].to_vec();
        let mut less = args.clone();
        less.truncate(args.len() - last);
        let more = [&args[..], &[0; 8]].concat();
        let wider = [&args[..], &[0]].concat();
        let narrower = args[..args.len() - 1].to_vec();
        for bad in [less, more, wider, narrower] {
            let mut c = call.clone();
            c.body = common::abi_bytes(&bad);
            assert_eq!(refused(&state, c), status::MALFORMED, "{}", bad.len());
        }
    }
    ok(&state, closing_call.clone());
    for bad in [
        Vec::new(),
        common::abi_bytes(&[0]),
        common::abi_bytes(&[0; 8]),
    ] {
        let mut c = closing_call.clone();
        c.body = bad;
        assert_eq!(refused(&state, c), status::MALFORMED);
    }
    let good = String::from_utf8(handover(NOW).body[4..].to_vec()).unwrap();
    let (less, _) = good.split_once(",\"miner_sig\"").unwrap();
    for bad in [format!("{less}}}"), good.replacen('{', "{\"a\":1,", 1)] {
        let mut c = handover(NOW);
        c.body = common::abi_bytes(bad.as_bytes());
        assert_eq!(refused(&state, c), status::MALFORMED, "{bad}");
    }
    let empty = received(at(STRANGER), &common::abi_bytes(b"{}"), NOW);
    let (_, out) = ok(&state, empty);
    assert!(testing::fields(&out.event_intents[0]).is_empty());
    for bad in [&common::abi_bytes(b"{\"a\":1}")[..], &[]] {
        let c = received(at(STRANGER), bad, NOW);
        assert_eq!(refused(&state, c), status::MALFORMED);
    }
}

#[test]
fn three_invoices_roll_into_one_unfunded_paid_message_but_one_refusal_never_does() {
    for paid in [true, false] {
        let start = deal(&open());
        let mut current = raw(start);
        for n in 1..=if paid { 3 } else { 1 } {
            let action = if paid {
                answer(n, 899)
            } else {
                no_answer(n, 899)
            };
            let (after, out) = ok(&current, action);
            assert!(reports(&out).is_empty());
            current = after;
        }
        let (_, boundary) = ok(&current, answer(4, 900));
        let notices: Vec<_> = boundary
            .outbound_intents
            .iter()
            .filter(|o| o.method_id == method::WALLET_PAID)
            .collect();
        if paid {
            assert_eq!(notices.len(), 1);
            let sent = notices[0];
            assert_eq!(sent.destination, seller_at());
            assert!(sent.extra.is_empty());
            let expected = report_of(totals_of(&[(600, 200, 90); 3], 0, 2));
            assert_eq!(reports(&boundary), [expected]);
        } else {
            assert!(notices.is_empty());
        }
    }
}

#[test]
fn the_unused_deployment_reserve_does_not_buy_time_or_request_credit() {
    let offer = terms();
    let backing = offer.handover_backing;
    let money = 5_000;
    let init = stream_deploy_call_with_terms(NOW, backing + money, &offer, 1);
    let deployed = testing::init::<Stream>(init);
    let original = testing::state(&deployed);
    assert_eq!(deal(&original).last_activity, u64::from(NOW));
    assert_eq!(deal(&original).funded, money);
    let [funding] = &deployed.event_intents[..] else {
        panic!("one funding")
    };
    assert_eq!(funding.event_name, event::STREAM_FUNDED);
    assert_eq!(testing::field(funding, "amount"), Some(money));
    for excess in [1, 100_001, 1_000_000] {
        let mut refund = received(book_at(), &tee_market_api::RECEIVE_BODY, NOW + 81);
        refund.value = vec![(2, excess)];
        refund.balance = vec![(2, backing + money + excess)];
        let (_, out) = ok(&original, refund);
        assert!(out.outbound_intents.is_empty());
        let [top] = &out.event_intents[..] else {
            panic!("one reserve return")
        };
        assert_eq!(top.event_name, event::STREAM_TOPPED_UP);
        assert_eq!(testing::state(&out), original);
    }
}

#[test]
fn two_handover_endpoints_emit_their_own_boxes_and_pay_the_backing_only_once() {
    let mut before = deal(&open());
    before.handover_sent = false;
    let backing = before.terms.handover_backing;
    let mut current = raw(before.clone());
    before.handover_sent = true;
    let expected = raw(before);
    for (offset, marker) in [(0, 0x31), (1, 0x42)] {
        let bytes = handover_body(
            a(STREAM),
            b"tee-market/v1/handover\0",
            &[marker; 32],
            &[marker; 80],
            &miner(),
        );
        let (after, out) = ok(
            &current,
            from(seller_at(), method::STREAM_HANDOVER, bytes, NOW + offset),
        );
        let mut expected = deal(&expected);
        expected.last_activity = u64::from(NOW + offset);
        assert_eq!(after, raw(expected));
        let [handover] = &out.event_intents[..] else {
            panic!("one handover")
        };
        assert!(testing::fields(handover).contains(&("enc".to_string(), vec![marker; 32])));
        if offset == 0 {
            let [pay] = &out.outbound_intents[..] else {
                panic!("one return")
            };
            assert_eq!(pay.destination, seller_at());
            assert_eq!(pay.extra[0].amount, backing - PAYOUT_FEE);
        } else {
            assert!(out.outbound_intents.is_empty());
        }
        current = after;
    }
}

#[test]
fn the_first_close_records_the_request_but_valid_seller_work_refreshes_the_timeout() {
    let (closing_state, requested) = closing(&open(), close(buyer_at(), NOW));
    assert_eq!(requested, u128::from(NOW));
    let before = NOW + TIMEOUT - 1;
    let past = NOW + TIMEOUT + 1;
    let (paid, out) = ok(&closing_state, answer(1, before));
    assert_eq!(out.outbound_intents[0].destination, seller_at());
    assert!(out.outbound_intents[0].extra[0].amount > 0);
    assert_eq!(deal(&paid).ends_at, u64::from(NOW));
    assert_eq!(deal(&paid).last_activity, u64::from(before));
    // Without a final close, even a late authenticated invoice is accepted.
    ok(&closing_state, answer(1, past));
    for (state, last) in [(&closing_state, NOW), (&paid, before)] {
        assert_eq!(
            refused(state, close(buyer_at(), last + TIMEOUT)),
            status::NOT_EXPIRED
        );
        let (finished, terminal) = ok(state, close(buyer_at(), last + TIMEOUT + 1));
        assert!(deal(&finished).done);
        assert!(terminal
            .outbound_intents
            .iter()
            .any(|o| o.destination == buyer_at() && o.method_id == method::RECEIVE));
    }
    assert_eq!(refused(&paid, close(buyer_at(), past)), status::NOT_EXPIRED);
}

#[test]
fn only_seller_actions_set_the_nineteen_and_twenty_one_minute_close_boundary() {
    let t = NOW + 120;
    for (act, last) in [
        (money(100_000, t), NOW),
        (answer(1, t), t),
        (no_answer(1, t), NOW),
        (handover(t), t),
    ] {
        let (active, _) = ok(&open(), act);
        let close_after = |minutes: u32| close(at(STRANGER), last + minutes * 60);
        assert_eq!(refused(&active, close_after(19)), status::NOT_EXPIRED);
        assert_eq!(refused(&active, close_after(20)), status::NOT_EXPIRED);
        let (ended, _) = ok(&active, close_after(21));
        assert!(deal(&ended).done);
    }
}

#[test]
fn a_strangers_receive_with_value_cannot_buy_time_and_the_book_alone_can_fund() {
    let initial = open();
    let now = NOW + 91;
    let receive = received(at(STRANGER), &tee_market_api::RECEIVE_BODY, now);
    let (unchanged, notice) = ok(&initial, receive);
    assert_eq!(unchanged, initial);
    assert_eq!(notice.event_intents.len(), 1);
    assert!(notice.outbound_intents.is_empty());
    let (funded, report) = ok(&initial, money(801, now));
    assert_eq!(
        testing::field(&report.event_intents[0], "amount"),
        Some(801)
    );
    assert_eq!(deal(&funded).last_activity, u64::from(NOW));
    let (closing, _) = closing(&funded, close(buyer_at(), now + 1));
    let (saved, refund) = ok(&closing, money(SEND + 7, now + 2));
    assert_eq!(closing, saved);
    let [back] = &refund.outbound_intents[..] else {
        panic!("one return")
    };
    assert_eq!(back.destination, buyer_at());
    assert_eq!(back.extra, common::shell(SEND + 7));
    assert_eq!(refund.event_intents.len(), 1);
    let event = &refund.event_intents[0];
    assert_eq!(testing::field(event, "amount"), Some(SEND + 7));
}

#[test]
fn the_seller_closes_one_second_past_the_seller_timeout() {
    let last = NOW + 100;
    let (raw, _) = ok(&open(), answer(1, last));
    let end = last + TIMEOUT;
    assert_eq!(refused(&raw, close(seller_at(), end)), status::NOT_EXPIRED);
    let (done, out) = ok(&raw, close(seller_at(), end + 1));
    assert!(deal(&done).done);
    assert_eq!(out.status_code, 0);
    let final_notices: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|o| o.method_id == method::MARKET_ENDED)
        .collect();
    assert_eq!(final_notices.len(), 1);
    assert_eq!(final_notices[0].destination, book_at());
}
