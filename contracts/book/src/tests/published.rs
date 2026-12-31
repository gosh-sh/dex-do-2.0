//! M §3.1 and Sandbox X11.1: the values of the Book's events that a client reads, a provider field of a wrong
//! form, the return to an earlier selection and what a new deal publishes as received.
use super::*;

fn event<'a>(out: &'a MessageOutput, name: &str) -> &'a EventIntent {
    let found: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    assert_eq!(found.len(), 1, "{name}");
    assert_eq!(found[0].topics, [me().0.to_vec()]);
    found[0]
}

fn assert_fields(e: &EventIntent, expected: &[(&str, &[u8])]) {
    let expected: Vec<_> = expected
        .iter()
        .map(|(name, value)| (String::from(*name), value.to_vec()))
        .collect();
    assert_eq!(testing::fields(e), expected, "{}", e.event_name);
}

#[test]
fn a_deleted_offer_is_named_by_its_seller_provider_and_version() {
    let withdraw = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 1,
    );
    let (_, out) = ok(&listed(), withdraw);
    assert_fields(
        event(&out, "tee.offer.deleted"),
        &[
            ("provider", &sha256(ENDPOINT)),
            ("seller_wallet", &wallet(SELLER).0),
            ("signed_at", &u64::from(NOW).to_le_bytes()),
        ],
    );
}

/// S5: the end of a deal names its stream, its seller and whether the endpoint was handed over.
#[test]
fn the_end_of_a_deal_says_whether_the_endpoint_was_handed_over() {
    let (s, d) = with_deal();
    for handover in [false, true] {
        let body = EndedArgs {
            handover,
            seller_wallet: wallet(SELLER),
        }
        .to_body();
        let (_, out) = ok(&s, to(d.stream, method::MARKET_ENDED, body, 0, NOW + 5));
        assert_fields(
            event(&out, "tee.stream.ended"),
            &[
                ("handover", &u64::from(handover).to_le_bytes()),
                ("seller_wallet", &wallet(SELLER).0),
                ("stream", &d.stream.0),
            ],
        );
    }
}

#[test]
fn a_paid_out_deployment_names_its_stream() {
    let (failed, d) = failed_deal();
    let (_, out) = ok(&failed, reclaim_by(&d, 0));
    assert_fields(
        event(&out, "tee.stream.reclaimed"),
        &[("stream", &d.stream.0)],
    );
}

/// X11.1: the digest of the event is that of the exact native payload of the sell, its evidence included.
#[test]
fn x11_a_protected_offer_publishes_the_digest_of_its_whole_sell() {
    let evidence = b"offer evidence".to_vec();
    let mut args = sell_args(SELLER, NOW.into());
    args.protected = Some(tee_market_api::ProtectedSell {
        protected: tee_market_api::Protected {
            tee_profile_sha256: [0xA1; 32],
            offer_evidence_sha256: sha256(&evidence),
        },
        evidence,
    });
    let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    let body = args.to_body();
    let sell = to(
        wallet(SELLER),
        method::MARKET_SELL,
        body.clone(),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (_, out) = ok(&ready(), sell);
    assert!(body.ends_with(b"offer evidence"));
    assert_fields(
        event(&out, "tee.offer.protected"),
        &[
            ("offer_evidence_sha256", &sha256(b"offer evidence")),
            ("offer_sha256", &sha256(&body[4..])),
            ("provider", &sha256(ENDPOINT)),
            ("seller_wallet", &wallet(SELLER).0),
            ("signed_at", &u64::from(NOW).to_le_bytes()),
            ("tee_profile_sha256", &[0xA1; 32]),
        ],
    );
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.evidence", "data"),
        b"offer evidence"
    );
}

/// B3, B4: an order and a withdrawal name the endpoint by its 32-byte digest and by nothing else.
#[test]
fn a_provider_field_that_is_no_digest_is_malformed() {
    let s = listed();
    for provider in [
        vec![],
        vec![0; 31],
        vec![0; 33],
        sha256(ENDPOINT)[..31].to_vec(),
        ENDPOINT.to_vec(),
    ] {
        let mut order = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
        order.provider = provider.clone();
        let order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order.to_body(),
            money(),
            NOW + 1,
        );
        assert_eq!(refused(&s, order), status::MALFORMED, "{provider:?}");
        let withdraw = WithdrawArgs {
            provider: provider.clone(),
        };
        let withdraw = to(
            wallet(SELLER),
            method::MARKET_WITHDRAW,
            withdraw.to_body(),
            0,
            NOW + 1,
        );
        assert_eq!(refused(&s, withdraw), status::MALFORMED, "{provider:?}");
    }
}

/// K4: the previous selection approved again takes the Book back to it; the one that it replaces no longer
/// has an authority.
#[test]
fn k4_an_earlier_selection_approved_again_moves_the_book_back() {
    let (first, second) = ([0x51; 32], [0x52; 32]);
    let state = with_obligations();
    let run = |c: &Call, running: [u8; 32], approvals: &[[u8; 32]]| {
        let bytes = market_ring::tests::book_code_input(&state, c, params(), params(), approvals);
        let mut input = decode_message_input(&bytes).unwrap();
        input.selected_code_id = running;
        Book::process_message(input)
    };
    let upgrade = |target: &[u8; 32]| [&b"ACUG"[..], target, &[0xc5; 32], &[0; 4]].concat();
    for (running, approvals, target) in [
        (first, &[first, second][..], second),
        (second, &[first, second, first], first),
    ] {
        let out = run(&receive(0, NOW), running, approvals);
        assert_eq!(out.status_code, 0);
        let [sent] = out.outbound_intents.as_slice() else {
            panic!("one upgrade")
        };
        assert_eq!(
            (sent.destination, sent.method_id),
            (avm(me()), method::CODE_UPGRADE)
        );
        assert_eq!(sent.body, upgrade(&target));
        let own = to(me(), method::CODE_UPGRADE, upgrade(&target), 0, NOW);
        let out = run(&own, running, approvals);
        assert_eq!(out.status_code, 0);
        let selected = out.code_upgrade_intent.as_ref().unwrap();
        assert_eq!(selected.target_selected_code_id, target);
        assert_eq!(testing::applied(&state, &out), state);
    }
    let approvals = [first, second, first];
    let replaced = to(me(), method::CODE_UPGRADE, upgrade(&second), 0, NOW);
    let out = run(&replaced, [0x53; 32], &approvals);
    assert_eq!(out.status_code, status::UNAUTHORIZED);
    assert!(out.code_upgrade_intent.is_none());
    assert!(run(&receive(0, NOW), first, &approvals)
        .outbound_intents
        .is_empty());
}

/// S1, B5: the stream publishes as received what the Book sent of the buyer's money: the order less the
/// Book's callback charge; the seller's handover fee is not in it.
#[test]
fn s1_a_new_deal_publishes_the_buyers_money_less_the_books_charge() {
    let (_, out) = ok(
        &listed(),
        to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money() + 777,
            NOW + 1,
        ),
    );
    let d = dealt(&out);
    assert_eq!(d.terms.deal_money, money() + 777);
    assert_eq!(d.terms.handover_backing, OFFER_DEAL_FEE);
    let deploy = &out.outbound_intents[0];
    let mut init = Call::new(
        deploy.destination,
        Caller::Internal(avm(me())),
        deploy.method_id,
        deploy.body.clone(),
        NOW + 1,
    );
    init.value = vec![(2, deploy.extra[0].amount)];
    init.balance = init.value.clone();
    let opened = testing::init::<stream::Stream>(init);
    assert_eq!(opened.status_code, 0);
    let [funded] = &opened.event_intents[..] else {
        panic!("one event")
    };
    assert_eq!(funded.event_name, "tee.stream.funded");
    assert_eq!(funded.topics, [d.stream.0.to_vec()]);
    assert_fields(
        funded,
        &[(
            "amount",
            &(money() + 777 - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE).to_le_bytes(),
        )],
    );
}
