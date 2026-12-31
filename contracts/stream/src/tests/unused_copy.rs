//! The unused copy that publishes the code of the stream contract (`TEE_Market.md` §K2).
use super::*;

/// M §K2: the copy refuses every declared method, `avm.receive` and a callback that a live deal takes
/// from the same caller, and a code upgrade.
#[test]
fn the_unused_copy_refuses_every_call_that_a_live_deal_takes() {
    let domain = b"tee-market/v1/handover\0";
    let handover = handover_body(a(STREAM), domain, &[7; 32], &[8; 16], &miner());
    let refused_answer = cert(1, cert_status::REFUSED, 0, 0, 0);
    let mut calls = vec![
        from(seller_at(), method::STREAM_HANDOVER, handover, NOW),
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 1, 0, 1)),
            NOW,
        ),
        from(
            buyer_at(),
            method::STREAM_REFUSAL,
            refusal(1, refused_answer),
            NOW,
        ),
        from(common::avm(book()), method::STREAM_FUND, fund_body(), NOW),
        from(buyer_at(), method::STREAM_CLOSE, vec![], NOW),
    ];
    let declared = include_str!("../../avm-contract.toml");
    assert_eq!(declared.matches("[[abi.methods]]").count(), calls.len());
    let empty = tee_market_api::RECEIVE_BODY.to_vec();
    calls.push(from(buyer_at(), method::RECEIVE, empty, NOW));
    let mut callback = from(seller_at(), 1, Vec::new(), NOW);
    callback.callback = Some(CallbackHeader {
        cause_msg_hash: [1; 32],
        cause_address: at(STREAM),
        status_code: 0,
    });
    calls.push(callback);
    for taken in &calls {
        assert_eq!(call(&open(), taken.clone()).status_code, 0);
    }
    let upgrade = [&b"ACUG"[..], &[9; 32], &[7; 32], &[0; 4]].concat();
    calls.push(from(
        common::avm(book()),
        method::CODE_UPGRADE,
        upgrade,
        NOW,
    ));
    for refused_by_the_copy in calls {
        assert_ne!(refused(&[ROLE_PUBLICATION], refused_by_the_copy), 0);
    }
}

#[test]
fn the_address_and_state_of_a_publication_differ_from_the_books_deal_for_the_same_init() {
    let deal = stream_deploy_call_with_terms(NOW, BALANCE, &terms(), 1);
    let mut public = stream_deploy_call_with_terms(NOW, BALANCE, &terms(), 1);
    public.from = Caller::External([1; 32]);
    public.to = at(STRANGER);
    assert_eq!(public.body, deal.body);
    assert_ne!(public.to, deal.to);
    let copy = testing::init::<Stream>(public);
    assert_eq!(copy.status_code, 0);
    let state = testing::state(&copy);
    assert_eq!(state, [ROLE_PUBLICATION]);
    let live = testing::init::<Stream>(deal);
    assert_eq!(live.status_code, 0);
    assert_ne!(testing::state(&live), state);
    for (who, method, body) in [
        (
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, 1, 1, 0, 1)),
        ),
        (common::avm(book()), method::STREAM_FUND, fund_body()),
        (buyer_at(), method::STREAM_CLOSE, vec![]),
        (
            buyer_at(),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
        ),
    ] {
        let out = call(&state, from(who, method, body, NOW));
        assert_eq!(out.status_code, 1002);
        assert!(
            out.state_update.is_none()
                && out.event_intents.is_empty()
                && out.outbound_intents.is_empty()
        );
    }
}

#[test]
fn a_deal_refuses_the_upgrade_from_the_multisig_its_book_and_both_wallets() {
    let state = open();
    for who in [
        common::avm(book()),
        buyer_at(),
        seller_at(),
        common::avm(k1::multisig(&testing::shared())),
    ] {
        let body = [&b"ACUG"[..], &[9; 32], &[7; 32], &[0; 4]].concat();
        let out = call(&state, from(who, method::CODE_UPGRADE, body, NOW));
        assert_eq!(out.status_code, 1002);
        assert!(out.state_update.is_none() && out.code_upgrade_intent.is_none());
    }
}
