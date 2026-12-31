//! What a Stream takes from its own copied terms and certificates: the commission rate, both paid
//! statuses, the end of a registration, a void handover and an epoch without a paid amount.
use super::*;

fn paid_and_reported(state: &[u8], status: u8) -> (u128, u128) {
    let body = invoice(1, cert(1, status, 600, 200, 90));
    let (_, out) = ok(state, from(seller_at(), method::STREAM_INVOICE, body, NOW));
    let [pay, report] = &out.outbound_intents[..] else {
        panic!("a payment and a report: {out:?}")
    };
    assert_eq!(
        (pay.destination, pay.method_id),
        (seller_at(), method::RECEIVE)
    );
    assert_eq!(
        (report.destination, report.method_id),
        (common::avm(book()), method::MARKET_CLOSED)
    );
    (pay.extra[0].amount, report.extra[0].amount)
}

/// G3, S3: 400 fresh, 200 cached and 90 output tokens cost 800 + 100 + 720 units. The Book gets
/// the rate that this deal's terms carry, rounded up: 8.1 of 50 and 12.15 of 75 basis points.
#[test]
fn the_commission_follows_the_rate_copied_into_the_terms() {
    for (bp, commission) in [(50, 9), (75, 13), (0, 0)] {
        let mut state = deal(&open());
        state.terms.commission_bp = bp;
        let body = invoice(1, cert(1, cert_status::ANSWER, 600, 200, 90));
        let c = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        let (after, out) = ok(&raw(state), c);
        let report: u128 = out.outbound_intents[1].extra.iter().map(|e| e.amount).sum();
        assert_eq!(out.outbound_intents[0].extra[0].amount, 1_620);
        assert_eq!(report, commission, "{bp}");
        assert_eq!(deal(&after).epoch.commission, commission);
    }
}

/// S2, S3: a certificate of status 6 is paid exactly like one of status 1.
#[test]
fn an_invoice_of_status_6_pays_the_same_amount_and_commission() {
    for status in [1, 6] {
        assert_eq!(paid_and_reported(&open(), status), (1_620, 9), "{status}");
    }
}

/// S2: an invoice counts one second before the end of its registration, not at it nor after it.
#[test]
fn an_invoice_counts_only_before_the_end_of_its_registration() {
    let end = NOW + 100;
    let mut args = InvoiceArgs::from_body(&invoice(1, cert(1, 1, 10, 0, 10))).unwrap();
    args.registration.expires_at = end.into();
    let at = |time| from(seller_at(), method::STREAM_INVOICE, args.to_body(), time);
    assert!(deal(&ok(&open(), at(end - 1)).0).is_closed(1));
    for time in [end, end + 1] {
        assert_eq!(refused(&open(), at(time)), status::NOT_ACTIVE);
    }
}

/// S9, C2: a buyer key without a shared secret gets the signed void handover, 32 and 16 zero
/// bytes. It is a handover like any other: the seller's backing returns.
#[test]
fn a_signed_void_handover_returns_the_sellers_backing() {
    let mut waiting = deal(&open());
    waiting.handover_sent = false;
    let backing = waiting.terms.handover_backing;
    let domain = b"tee-market/v1/handover\0";
    let body = handover_body(a(STREAM), domain, &[0; 32], &[0; 16], &miner());
    let signature = common::wire::read_handover(&body).unwrap().miner_sig;
    let c = from(seller_at(), method::STREAM_HANDOVER, body, NOW);
    let (after, out) = ok(&raw(waiting), c);
    assert!(deal(&after).handover_sent);
    assert_eq!(refund_payouts(&out), [(seller_at(), backing - PAYOUT_FEE)]);
    assert_eq!(out.outbound_intents.len(), 1);
    let [event] = &out.event_intents[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.event_name, "tee.stream.handover");
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("ciphertext", EventValue::Data(vec![0; 16])),
            ("enc", EventValue::Data(vec![0; 32])),
            ("miner_sig", EventValue::Data(signature.to_vec())),
        ])
    );
}

/// S10: an epoch whose only invoice was paid nothing sends no totals; the next epoch starts empty.
#[test]
fn an_epoch_paid_nothing_sends_no_totals() {
    let settled = |balance| {
        let body = invoice(1, cert(1, 1, 600, 200, 90));
        let mut c = from(seller_at(), method::STREAM_INVOICE, body, NOW);
        c.balance = vec![(2, balance)];
        ok(&open(), c).0
    };
    let least = economics::invoice_keep() + ROUTE;
    let e = tee_market_api::mining_epoch(NOW.into());
    for (balance, amount) in [(least, 0), (least + PAYOUT_FEE + 1, 1)] {
        let state = settled(balance);
        let totals = deal(&state).epoch;
        assert_eq!((totals.paid_n, totals.amount), (1, amount));
        let (after, out) = refuse(&state, 2, (e + 1) * EPOCH);
        assert_eq!(reports(&out).len(), usize::from(amount > 0));
        assert_eq!(deal(&after).epoch, totals_of(&[], 1, e + 1));
    }
}

#[test]
fn both_paid_statuses_use_the_smaller_of_the_signed_amount_and_the_spendable_units() {
    let keep = economics::invoice_keep() + ROUTE;
    for status in [1, 6] {
        for amount in [0, 1, 7, 1600, 1620] {
            let body = invoice(1, cert(1, status, 600, 200, 90));
            let mut action = from(seller_at(), method::STREAM_INVOICE, body, NOW);
            action.balance = vec![(
                2,
                if amount == 0 {
                    keep
                } else {
                    keep + PAYOUT_FEE + amount
                },
            )];
            let (after, out) = ok(&open(), action);
            let epoch = deal(&after).epoch;
            assert_eq!((epoch.paid_n, epoch.amount), (1, amount));
            assert!(deal(&after).is_closed(1));
            let earnings: u128 = out
                .outbound_intents
                .iter()
                .filter(|x| x.method_id == method::RECEIVE)
                .flat_map(|x| &x.extra)
                .map(|p| p.amount)
                .sum();
            assert_eq!(earnings, amount);
            let [report] = &out
                .outbound_intents
                .iter()
                .filter(|o| o.method_id == method::MARKET_CLOSED)
                .collect::<Vec<_>>()[..]
            else {
                panic!("one report")
            };
            let receipt = ClosedArgs::from_body(&report.body).unwrap();
            assert_eq!(
                (receipt.list.rows[0].status, receipt.amount),
                (status, amount)
            );
        }
    }
}

#[test]
fn a_covered_report_pays_its_seller_once_and_never_retries_a_late_book_answer() {
    let keep = economics::invoice_keep() + ROUTE;
    for status in [1, 6] {
        for amount in [1, 1_620] {
            let mut action = from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert(1, status, 600, 200, 90)),
                NOW + 10,
            );
            action.balance = vec![(2, keep + PAYOUT_FEE + amount)];
            let (saved, out) = ok(&covered_open(), action.clone());
            assert_eq!(out.outbound_intents.len(), 2);
            assert!(out.callback_intents.is_empty());
            let pay = &out.outbound_intents[0];
            assert_eq!(
                (pay.destination, pay.method_id, pay.extra[0].amount),
                (seller_at(), method::RECEIVE, amount)
            );
            let report = &out.outbound_intents[1];
            assert_eq!(
                (report.destination, report.method_id),
                (common::avm(book()), method::MARKET_CLOSED)
            );
            let result = ClosedArgs::from_body(&report.body).unwrap();
            assert_eq!(
                (result.list.rows[0].status, result.amount),
                (status, amount)
            );
            let repeated = call(&saved, action);
            assert_eq!(repeated.status_code, 1006);
            assert!(repeated.state_update.is_none() && repeated.outbound_intents.is_empty());
            for code in [0, 1007] {
                let mut late = from(
                    common::avm(book()),
                    method::MARKET_CLOSED,
                    report.body.clone(),
                    NOW + 11,
                );
                late.callback = Some(CallbackHeader {
                    cause_msg_hash: [11; 32],
                    cause_address: at(STREAM),
                    status_code: code,
                });
                let out = call(&saved, late);
                assert!(
                    out.outbound_intents.is_empty()
                        && out.event_intents.is_empty()
                        && out.callback_intents.is_empty()
                );
                assert!(deal(&saved).is_closed(1));
            }
        }
    }
}
