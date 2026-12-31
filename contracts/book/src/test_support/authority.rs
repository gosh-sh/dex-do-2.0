//! TEE_Market.md K1: the Book compares every sender, every event source and topic and every address of a body
//! whole. The right address with one wrong half, and an external message, have no effect.
use super::*;
use common::testing::{foreign_callers, halves};
use market_ring::tests::{book_code_input, eligibility_event, input_reads, ring_part};
use tee_market_api::{EligibilityPage, EligibilityWindow, ELIGIBILITY_EVENT_CLASS};

fn root() -> Address {
    k1::mining_root(&shared())
}

fn window() -> EligibilityWindow {
    EligibilityWindow {
        endpoint: sha256(ENDPOINT),
        admitted_epoch: 0,
        removed_epoch: u64::MAX,
    }
}

fn sale() -> Call {
    let body = sell(SELLER, NOW.into());
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        body,
        OFFER_DEAL_FEE,
        NOW,
    )
}

fn purchase() -> Call {
    let body = order_body(PRICES, CTX);
    to(wallet(BUYER), method::MARKET_ORDER, body, money(), NOW + 1)
}

#[test]
fn every_method_of_a_book_takes_only_the_whole_address_of_its_caller() {
    let (dealt, deal) = with_deal();
    let (covered, r) = covered_order(1, covered_money(), 5, wallet(42));
    let page = EligibilityPage {
        seq: 0,
        start: 0,
        more: false,
        windows: vec![window()],
    };
    let ended = EndedArgs {
        handover: true,
        seller_wallet: deal.terms.seller.wallet,
    };
    for (what, state, good) in [
        ("sell", ready(), sale()),
        (
            "sandbox_referral",
            ready(),
            referral_call(lease_of(&r), &r, NOW),
        ),
        ("covered order", with_referral(&r), covered),
        (
            "eligibility_page",
            ready(),
            to(
                root(),
                method::BOOK_ELIGIBILITY_PAGE,
                page.to_body(),
                0,
                NOW,
            ),
        ),
    ] {
        let Caller::Internal(right) = good.from else {
            panic!("{what}: an account calls it")
        };
        for from in foreign_callers(right) {
            let bad = Call {
                from,
                ..good.clone()
            };
            let code = refused(&state, bad);
            assert_eq!(code, status::UNAUTHORIZED, "{what} {from:?}");
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        if what == "eligibility_page" {
            assert_eq!(refused(&state, good), status::NOT_READY);
            continue;
        }
        ok(&state, good);
    }
    // K1: any account of the DApp of the Book but the Book itself is a stream of it.
    for (what, method, body) in [
        ("closed", method::MARKET_CLOSED, closed_body(&deal, 1, 10)),
        ("ended", method::MARKET_ENDED, ended.to_body()),
    ] {
        let good = to(deal.stream, method, body, 0, NOW + 2);
        let [foreign, _, external] = foreign_callers(avm(deal.stream));
        for from in [foreign, external, Caller::Internal(avm(me()))] {
            let bad = Call {
                from,
                ..good.clone()
            };
            assert_eq!(refused(&dealt, bad), status::UNAUTHORIZED, "{what}");
        }
        ok(&dealt, good);
    }
}

/// B2: a withdrawal removes the offer of its sender; one half of the seller's address owns no offer.
#[test]
fn only_the_whole_address_of_the_seller_withdraws_its_offer() {
    let s = listed();
    let good = to(wallet(SELLER), method::MARKET_WITHDRAW, Vec::new(), 0, NOW);
    let [dapp, account, external] = foreign_callers(avm(wallet(SELLER)));
    for from in [dapp, account] {
        let foreign = Call {
            from,
            ..good.clone()
        };
        let (kept, out) = ok(&s, foreign);
        assert_eq!(book(&kept).offers, book(&s).offers);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
    let signed = Call {
        from: external,
        ..good.clone()
    };
    assert_eq!(refused(&s, signed), status::UNAUTHORIZED);
    assert!(book(&ok(&s, good).0).offers.is_empty());
}

/// B4: an order names the seller by its whole address.
#[test]
fn an_order_names_the_whole_address_of_the_seller() {
    let s = listed();
    for wrong in halves(wallet(SELLER)) {
        let mut args = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
        args.seller_wallet = wrong;
        let bad = Call {
            body: args.to_body(),
            ..purchase()
        };
        assert_eq!(refused(&s, bad), status::NO_OFFER);
    }
    ok(&s, purchase());
}

/// B §2, B §5: `sell` and `order` take the market values only from the parameters contract and the eligibility
/// changes only from the mining root, by the whole source and the whole topic.
#[test]
fn a_trade_reads_only_events_of_the_whole_address_of_their_contract() {
    let market_class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let market_class = u64::from_le_bytes(market_class[..8].try_into().unwrap());
    let market = encode_event_fields(&[EventField {
        name: "market".into(),
        value: EventValue::Data(market_json(&values())),
    }])
    .unwrap();
    for (state, trade) in [(ready(), sale()), (listed(), purchase())] {
        // The sources and topics of the market values and of the eligibility changes.
        let run = |market_at: [Address; 2], change_at: [Address; 2]| {
            let change = eligibility_event(1, &window());
            let reads = [
                (
                    avm(market_at[0]),
                    market_class,
                    ring_part(
                        market_class,
                        event::PARAMS_MARKET,
                        market_at[1],
                        core::slice::from_ref(&market),
                    ),
                ),
                (
                    avm(change_at[0]),
                    ELIGIBILITY_EVENT_CLASS,
                    ring_part(
                        ELIGIBILITY_EVENT_CLASS,
                        event::ROOT_ELIGIBILITY,
                        change_at[1],
                        &[change],
                    ),
                ),
            ];
            let bytes = input_reads(&state, &trade, &reads);
            Book::process_message(decode_message_input(&bytes).unwrap())
        };
        let (params, root) = (params(), root());
        for wrong in halves(params) {
            for market_at in [[wrong, params], [params, wrong]] {
                let out = run(market_at, [root; 2]);
                assert_eq!(out.status_code, status::NOT_READY);
                assert!(out.state_update.is_none() && out.outbound_intents.is_empty());
            }
        }
        let eligible = |out: &MessageOutput| {
            book(&testing::applied(&state, out))
                .retained
                .iter()
                .any(|r| matches!(r, RetainedBookRecord::MiningEligibility { .. }))
        };
        for wrong in halves(root) {
            for change_at in [[wrong, root], [root, wrong]] {
                assert!(!eligible(&run([params; 2], change_at)));
            }
        }
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        assert!(eligible(&run([params; 2], [root; 2])));
        #[cfg(feature = "provider-eligibility-prototype")]
        // Even the canonical legacy Root list is ignored by selling and
        // ordering. Parameter full-address authentication is unchanged.
        assert!(!eligible(&run([params; 2], [root; 2])));
    }
}

/// K4: the Book upgrades only itself, to the code of an event of the parameters contract.
#[test]
fn an_upgrade_needs_the_whole_address_of_the_book_and_of_the_parameters() {
    let s = listed();
    let body = [&b"ACUG"[..], &[0x51; 32], &[0xc5; 32], &[0; 4]].concat();
    let good = to(me(), method::CODE_UPGRADE, body, 0, NOW);
    let run = |c: &Call, source, topic| {
        let bytes = book_code_input(&s, c, source, topic, &[[0x51; 32]]);
        Book::process_message(decode_message_input(&bytes).unwrap())
    };
    let mut refusals = Vec::new();
    for wrong in halves(me()) {
        let mut foreign = good.clone();
        foreign.from = Caller::Internal(avm(wrong));
        refusals.push(run(&foreign, params(), params()));
    }
    for wrong in halves(params()) {
        refusals.push(run(&good, wrong, params()));
        refusals.push(run(&good, params(), wrong));
    }
    for (i, out) in refusals.iter().enumerate() {
        assert_eq!(out.status_code, status::UNAUTHORIZED, "{i}");
        assert!(out.code_upgrade_intent.is_none() && out.state_update.is_none());
    }
    let out = run(&good, params(), params());
    assert_eq!(out.status_code, 0);
    assert!(out.code_upgrade_intent.is_some());
}

/// B5: a deployment is settled only by the answer of the whole address of its stream to a message of this Book.
#[test]
fn a_deploy_answer_is_matched_by_whole_addresses() {
    let (s, deal) = with_deal();
    for code in [0, 63] {
        let answer = |stream: Address, cause: Address| {
            let mut c = capacity_callback(stream, code, 40, StateOutputMode::FullReplace);
            c.callback.as_mut().unwrap().cause_address = avm(cause);
            call(&s, c)
        };
        let foreign = halves(deal.stream).map(|stream| answer(stream, me()));
        let other_cause = halves(me()).map(|cause| answer(deal.stream, cause));
        for out in foreign.iter().chain(&other_cause) {
            assert_eq!(testing::applied(&s, out), s);
            assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        }
        assert_ne!(testing::applied(&s, &answer(deal.stream, me())), s);
    }
}
