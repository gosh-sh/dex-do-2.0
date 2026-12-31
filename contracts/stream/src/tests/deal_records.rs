//! What a handover and an epoch's work publish, when idle time starts again, and what a refused
//! or returned Book report leaves behind.
use super::*;

fn stranger_close(time: u32) -> Call {
    from(at(STRANGER), method::STREAM_CLOSE, Vec::new(), time)
}

/// The Book's answer to a report, with the value that the network returns to the stream.
fn returned(value: u128, status_code: u32) -> Call {
    let mut c = from(common::avm(book()), 0, Vec::new(), NOW + 2);
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: at(STREAM),
        status_code,
    });
    c.value = vec![(SHELL_CURRENCY_ID, value)];
    c
}

fn methods(out: &MessageOutput) -> Vec<u64> {
    out.outbound_intents.iter().map(|o| o.method_id).collect()
}

/// M §3 `tee.stream.handover`: the event carries the three fields of the accepted body.
#[test]
fn the_handover_event_carries_the_exact_accepted_body() {
    let body = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 40],
        &miner(),
    );
    let sent = common::wire::read_handover(&body).unwrap();
    let mut state = deal(&open());
    state.handover_sent = false;
    let (_, out) = ok(
        &raw(state),
        from(seller_at(), method::STREAM_HANDOVER, body, NOW),
    );
    let [event] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.event_name, event::STREAM_HANDOVER);
    assert_eq!(event.topics, [a(STREAM).0.to_vec()]);
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("ciphertext", EventValue::Data(vec![8; 40])),
            ("enc", EventValue::Data(vec![7; 32])),
            ("miner_sig", EventValue::Data(sent.miner_sig.to_vec())),
        ])
    );
}

/// M G5: a buyer refusal settles its number but cannot prolong seller silence.
#[test]
fn an_accepted_refusal_does_not_restart_the_seller_timeout() {
    let (paid, _) = pay(&open(), 1, (600, 200, 90), NOW + 10);
    let (refused_too, _) = refuse(&paid, 2, NOW + 500);
    assert_eq!(deal(&refused_too).last_activity, u64::from(NOW + 10));
    let boundary = NOW + 10 + 1_200;
    for state in [&paid, &refused_too] {
        assert_eq!(
            refused(state, stranger_close(boundary)),
            status::NOT_EXPIRED
        );
        let (done, _) = ok(state, stranger_close(boundary + 1));
        assert!(deal(&done).done);
    }
}

/// Vote §5: the work of an epoch names the digest of this deal's own provider.
#[test]
fn an_epochs_work_names_the_provider_of_its_own_deal() {
    for provider in [
        b"https://openrouter.ai/api/v1".to_vec(),
        b"https://api.example.com/v1".to_vec(),
    ] {
        let mut state = deal(&open());
        state.terms.seller.provider = provider.clone();
        let (state, out) = pay(&raw(state), 1, (600, 200, 90), NOW);
        assert!(reports(&out).is_empty());
        let (_, out) = refuse(&state, 2, NOW + EPOCH);
        let [work] = &reports(&out)[..] else {
            panic!("one delivery: {out:?}")
        };
        assert_eq!(work.provider_id, sha256(&provider));
        assert_eq!(work.totals, totals_of(&[(600, 200, 90)], 0, 3));
    }
}

/// Sandbox X7.2: a report that the Book refused leaves the payment, the request number and the
/// epoch's work as they are, and the returned commission goes to the buyer at the later close.
#[test]
fn a_refused_report_keeps_the_work_and_its_money_goes_out_at_the_close() {
    let (paid, _) = pay(&covered_open(), 1, (600, 200, 90), NOW);
    let commission = deal(&paid).epoch.commission;
    assert!(commission > 0);
    let (after, out) = ok(&paid, returned(commission, status::NOT_READY));
    assert_eq!(after, paid);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    assert_eq!(
        refused(
            &after,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert(1, 1, 600, 200, 90)),
                NOW + 3
            )
        ),
        status::CLOSED
    );
    let (_, out) = refuse(&after, 2, NOW + EPOCH);
    let work: Vec<_> = reports(&out).into_iter().map(|p| p.totals).collect();
    assert_eq!(work, [totals_of(&[(600, 200, 90)], 0, 3)]);

    let mut closing = deal(&after);
    closing.ends_at = NOW.into();
    let close = |balance| {
        let out = done_close(&raw(closing.clone()), balance);
        assert_eq!(out.status_code, 0);
        let to_buyer: Vec<_> = refund_payouts(&out);
        assert_eq!(to_buyer.len(), 1);
        assert_eq!(to_buyer[0].0, buyer_at());
        to_buyer[0].1
    };
    assert_eq!(close(BALANCE + commission), close(BALANCE) + commission);
}

/// Sandbox X7.2: each report leaves with its own request; the close sends the one `ended` and no
/// report, and nothing is reported after it.
#[test]
fn the_last_report_leaves_before_the_single_end_of_the_deal() {
    let mut closing = deal(&covered_open());
    closing.ends_at = u64::from(NOW) + 5;
    let (reported, out) = pay(&raw(closing), 1, (600, 200, 90), NOW + 5);
    let sent = methods(&out);
    let count = |sent: &[u64], method| sent.iter().filter(|m| **m == method).count();
    assert_eq!(count(&sent, method::MARKET_CLOSED), 1);
    assert_eq!(count(&sent, method::MARKET_ENDED), 0);
    // The invoice is accepted on the request timestamp and extends seller activity.
    assert_eq!(
        refused(&reported, stranger_close(NOW + 5 + 1_200)),
        status::NOT_EXPIRED
    );
    let (done, out) = ok(&reported, stranger_close(NOW + 5 + 1_201));
    let sent = methods(&out);
    assert_eq!(count(&sent, method::MARKET_CLOSED), 0);
    assert_eq!(count(&sent, method::MARKET_ENDED), 1);
    assert_eq!(
        refused(
            &done,
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(2, cert(2, 1, 600, 200, 90)),
                NOW + 5
            )
        ),
        status::CLOSED
    );
}

/// Sandbox X7.2: the authorized deal outlives its lease. An invoice after the lease's end still
/// pays the seller and reports its commission once.
#[test]
fn a_covered_invoice_after_the_end_of_the_lease_settles_once() {
    let settle = |lease_ends_at| {
        let mut state = deal(&covered_open());
        state.terms.covered.as_mut().unwrap().lease_ends_at = lease_ends_at;
        let state = raw(state);
        let (after, out) = pay(&state, 1, (600, 200, 90), NOW + 10);
        let again = from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 600, 200, 90)),
            NOW + 11,
        );
        assert_eq!(refused(&after, again), status::CLOSED);
        out.outbound_intents
    };
    let during = settle(u64::from(NOW) + 1_000);
    assert_eq!(during.len(), 2);
    assert_eq!(settle(u64::from(NOW) + 10), during);
    assert_eq!(settle(u64::from(NOW) - 1), during);
}
