//! S10: each mining epoch's totals leave the stream once, with the first accepted call of a
//! later epoch, and the next epoch starts from nothing. Expected values come from the rule.
use super::*;
use tee_market_api::EpochTotals;

/// A later epoch than that of `NOW`, which is 3: S10 numbers them `floor(now / 300)`.
const LATER: u32 = 2_705;

/// The totals of epoch 3 in every state here; the values are arbitrary and all different.
const EARLIER: EpochTotals = EpochTotals {
    epoch: 3,
    input: 610,
    cached: 200,
    output: 97,
    amount: 123_456,
    commission: 618,
    paid_n: 2,
    refused_n: 1,
};

fn with_earlier_totals(ends_at: u32) -> Vec<u8> {
    let mut s = deal(&open());
    s.epoch = EARLIER;
    s.ends_at = ends_at.into();
    // There may be unpaid epoch totals even after seller activity in a later
    // epoch; keep the first-close fixture inside the seller timeout.
    if ends_at == 0 {
        s.last_activity = u64::from(LATER - 1_200);
    }
    raw(s)
}

fn repeated_handover() -> Call {
    let body = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[7; 32],
        &[8; 16],
        &miner(),
    );
    from(seller_at(), method::STREAM_HANDOVER, body, LATER)
}

fn top_up() -> Call {
    let mut c = from(common::avm(book()), method::STREAM_FUND, fund_body(), LATER);
    c.value = vec![(SHELL_CURRENCY_ID, 1)];
    c
}

fn start_of_closing() -> Call {
    from(buyer_at(), method::STREAM_CLOSE, Vec::new(), LATER)
}

fn refusal_of_the_buyer(time: u32) -> Call {
    let body = refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0));
    from(buyer_at(), method::STREAM_REFUSAL, body, time)
}

/// The one delivery of the earlier totals: the first message of its call, without money.
fn assert_delivers_the_earlier_totals(out: &MessageOutput, name: &str) {
    let expected = PaidArgs {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        totals: EARLIER,
        provider_id: sha256(b"https://openrouter.ai/api/v1"),
    };
    assert_eq!(reports(out), [expected], "{name}");
    assert_eq!(
        out.outbound_intents[0].method_id,
        method::WALLET_PAID,
        "{name}"
    );
}

#[test]
fn s10_each_accepted_call_of_a_later_epoch_sends_the_earlier_totals_once() {
    let empty = EpochTotals {
        epoch: 9,
        ..Default::default()
    };
    // 5 input and 5 output tokens cost 50, of which the commission is 0.5 percent.
    let one_paid = EpochTotals {
        input: 5,
        output: 5,
        amount: 50,
        commission: 1,
        paid_n: 1,
        ..empty
    };
    let one_refused = EpochTotals {
        refused_n: 1,
        ..empty
    };
    let invoiced = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(1, cert(1, cert_status::ANSWER, 5, 0, 5)),
        LATER,
    );
    let last = from(at(STRANGER), method::STREAM_CLOSE, Vec::new(), LATER);
    let active = with_earlier_totals(0);
    let ended = with_earlier_totals(NOW + 1);
    for (name, state, c, totals) in [
        ("handover", &active, repeated_handover(), empty),
        ("invoice", &active, invoiced, one_paid),
        ("refusal", &active, refusal_of_the_buyer(LATER), one_refused),
        ("fund", &active, top_up(), empty),
        ("first close", &active, start_of_closing(), empty),
        ("final close", &ended, last, empty),
    ] {
        let (after, out) = ok(state, c);
        assert_delivers_the_earlier_totals(&out, name);
        assert_eq!(deal(&after).epoch, totals, "{name}");
        assert_eq!(deal(&after).done, name == "final close");
        // The next accepted call of the same epoch has nothing left to send.
        if !deal(&after).done {
            let body = refusal(2, cert(2, cert_status::REFUSED, 0, 0, 0));
            let c = from(buyer_at(), method::STREAM_REFUSAL, body, LATER + 1);
            let (_, next) = ok(&after, c);
            assert!(reports(&next).is_empty(), "{name}");
        }
    }
}

/// S10: ordinary legacy rollover may skip unfunded work; refusal and an
/// explicit close preserve paid work atomically when its route cannot fit.
/// The funded case holds exactly the required outgoing routes.
#[test]
fn s10_a_delivery_goes_only_when_the_balance_covers_its_route() {
    let state = with_earlier_totals(0);
    for (name, c, own_messages) in [
        ("handover", repeated_handover(), 0),
        ("refusal", refusal_of_the_buyer(LATER), 1),
        ("fund", top_up(), 0),
        ("first close", start_of_closing(), 0),
    ] {
        let with = |balance| {
            let mut c = c.clone();
            if name == "fund" {
                // The balance here is the actual post-rent native amount,
                // inclusive of the caller's contingent return funding.
                let mut c = funded_example(&state, c);
                c.balance = vec![(SHELL_CURRENCY_ID, balance)];
                let out = testing::call::<Stream>(&state, c);
                assert_eq!(out.status_code, 0);
                (testing::state(&out), out)
            } else {
                c.balance = vec![(SHELL_CURRENCY_ID, balance)];
                ok(&state, c)
            }
        };
        let keep = if name == "refusal" {
            economics::invoice_keep()
        } else {
            0
        };
        let (after, out) = with((1 + own_messages) * ROUTE + keep);
        assert_delivers_the_earlier_totals(&out, name);
        assert_eq!(out.outbound_intents.len() as u128, 1 + own_messages);

        if matches!(name, "refusal" | "first close") {
            let mut c = c.clone();
            c.balance = vec![(SHELL_CURRENCY_ID, ROUTE - 1)];
            assert_eq!(refused(&state, c), status::NOT_COVERED);
            continue;
        }
        let (unsent, out) = with(ROUTE - 1);
        assert!(reports(&out).is_empty(), "{name}");
        assert_eq!(out.outbound_intents.len() as u128, own_messages, "{name}");
        assert_eq!(unsent, after, "{name}");
    }
}

/// The totals and the deal's paid sum stop at their greatest value and never start again.
#[test]
fn s10_totals_at_their_greatest_value_do_not_wrap() {
    let mut s = deal(&open());
    s.paid = u128::MAX - 1;
    s.epoch = EpochTotals {
        epoch: 3,
        input: u64::MAX - 4,
        cached: u64::MAX,
        output: u64::MAX - 4,
        amount: u128::MAX - 40,
        commission: u128::MAX,
        paid_n: u32::MAX,
        refused_n: u32::MAX,
    };
    let state = raw(s);
    let invoiced = from(
        seller_at(),
        method::STREAM_INVOICE,
        invoice(2, cert(2, cert_status::ANSWER, 5, 1, 5)),
        NOW,
    );
    assert_eq!(refused(&state, invoiced), status::MALFORMED);
    assert_eq!(
        refused(&state, refusal_of_the_buyer(NOW)),
        status::MALFORMED
    );
    let (_, out) = ok(&state, top_up());
    assert_eq!(reports(&out)[0].totals, deal(&state).epoch);
}
