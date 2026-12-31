//! TEE_Market.md K1: the deal compares every sender and every address of a body whole. The right address with
//! one wrong half, and an external message, get what a stranger gets.
use super::*;
use common::testing::{foreign_callers, halves};

#[test]
fn every_method_of_a_deal_takes_only_the_whole_address_of_its_caller() {
    let (seller, buyer) = (terms().seller.wallet, terms().buyer_wallet);
    let handover = handover_body(
        a(STREAM),
        b"tee-market/v1/handover\0",
        &[1; 32],
        &[2; 16],
        &miner(),
    );
    let refused_one = refusal(1, cert(1, cert_status::REFUSED, 0, 0, 0));
    let unauthorized = status::UNAUTHORIZED;
    for (what, method, right, body, code) in [
        (
            "handover",
            method::STREAM_HANDOVER,
            seller,
            handover,
            unauthorized,
        ),
        (
            "invoice",
            method::STREAM_INVOICE,
            seller,
            invoice(1, cert(1, 1, 10, 0, 10)),
            unauthorized,
        ),
        (
            "refusal, buyer",
            method::STREAM_REFUSAL,
            buyer,
            refused_one.clone(),
            unauthorized,
        ),
        (
            "refusal list, seller",
            method::STREAM_INVOICE,
            seller,
            invoice(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
            unauthorized,
        ),
        (
            "fund",
            method::STREAM_FUND,
            book(),
            fund_body(),
            unauthorized,
        ),
        // Anyone may close after seller silence; before that only the buyer
        // can request it, using the whole buyer address.
        (
            "close",
            method::STREAM_CLOSE,
            buyer,
            Vec::new(),
            status::NOT_EXPIRED,
        ),
    ] {
        let good = from(common::avm(right), method, body, NOW);
        for from in foreign_callers(common::avm(right)) {
            let bad = Call {
                from,
                ..good.clone()
            };
            assert_eq!(refused(&open(), bad), code, "{what} {from:?}");
        }
        // No method assigns the deal to another seller: the terms of the order stay.
        assert_eq!(deal(&ok(&open(), good).0).terms, terms(), "{what}");
    }
}

/// A seller (or any stranger) cannot request a close of an active deal.
#[test]
fn the_seller_and_strangers_can_close_only_after_seller_silence() {
    let boundary = NOW + 1_200;
    let (seller, buyer) = (terms().seller.wallet, terms().buyer_wallet);
    let mut callers = foreign_callers(common::avm(buyer)).to_vec();
    callers.push(Caller::Internal(common::avm(seller)));
    for caller in callers {
        let mut close = from(buyer_at(), method::STREAM_CLOSE, Vec::new(), boundary);
        close.from = caller;
        assert_eq!(refused(&open(), close), status::NOT_EXPIRED);
        let mut close = from(buyer_at(), method::STREAM_CLOSE, Vec::new(), boundary + 1);
        close.from = caller;
        assert!(deal(&ok(&open(), close).0).done);
    }
}

/// S7: the money of a fund that names another payer goes back; only the whole buyer wallet funds the deal.
#[test]
fn a_fund_is_kept_only_for_the_whole_address_of_the_buyer() {
    let buyer = terms().buyer_wallet;
    let fund = |payer| {
        let body = FundArgs { payer }.to_body();
        let mut c = from(common::avm(book()), method::STREAM_FUND, body, NOW);
        c.value = vec![(2, 100_000)];
        c.balance = vec![(2, BALANCE + 100_000)];
        ok(&open(), c)
    };
    for payer in halves(buyer) {
        let (state, out) = fund(payer);
        assert_eq!(state, open());
        let [back] = &out.outbound_intents[..] else {
            panic!("one refund: {out:?}")
        };
        assert_eq!(back.destination, common::avm(payer));
    }
    let (state, out) = fund(buyer);
    assert_eq!(deal(&state).funded, BALANCE + 100_000);
    assert!(out.outbound_intents.is_empty());
}

/// S5: only money that the whole address of the book returns to a finished deal is shared out again.
#[test]
fn only_the_whole_address_of_the_book_returns_money_to_a_finished_deal() {
    let mut done = deal(&open());
    done.done = true;
    let done = raw(done);
    let receive = |who: Caller| {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut c = from(common::avm(book()), method::RECEIVE, body, NOW);
        c.from = who;
        c.value = vec![(2, 1_000_000 + PAYOUT_FEE)];
        c.balance = vec![(2, 1_000_000 + PAYOUT_FEE)];
        ok(&done, c).1
    };
    for who in foreign_callers(common::avm(book())) {
        assert!(receive(who).outbound_intents.is_empty(), "{who:?}");
    }
    let out = receive(Caller::Internal(common::avm(book())));
    let to: Vec<_> = out.outbound_intents.iter().map(|o| o.destination).collect();
    assert_eq!(to, [buyer_at()]);
}

#[test]
fn a_callback_counts_only_for_the_whole_address_of_the_deal() {
    let answer = |cause: Address| {
        let mut c = from(buyer_at(), 0xDEAD, Vec::new(), NOW);
        c.callback = Some(CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: common::avm(cause),
            status_code: 0,
        });
        c
    };
    for wrong in halves(a(STREAM)) {
        assert_eq!(refused(&open(), answer(wrong)), status::MALFORMED);
    }
    assert_eq!(ok(&open(), answer(a(STREAM))).0, open());
}
