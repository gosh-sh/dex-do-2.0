//! W6, NACKL §5 and Vote §§2, 3: what the wallet publishes of its machine and what it passes on to its Boosts.
use super::*;

/// W6: the machine's hardware and epoch are those of the answer, for a delivery and for a recheck.
#[test]
fn w6_the_machine_event_has_the_hardware_and_the_epoch_of_the_answer() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let order = 7u64.to_le_bytes().to_vec();
    let assigned = testing::state(&order_callback(&pending, order_destination(), 1, 0, order));
    let delivered = nitro_answer(&assigned, true, order_success([0x41; 32], 17));
    let recheck = deployment_body(0, [0x42; 32], 18, 11, true);
    let rechecked = nitro_answer(&testing::state(&delivered), true, recheck);
    for (out, hardware, epoch) in [(delivered, 0x41, 17u64), (rechecked, 0x42, 18)] {
        let [e] = &out.event_intents[..] else {
            panic!("one event")
        };
        assert_eq!(e.event_name, "tee.machine");
        assert_eq!(e.topics, [me().0.to_vec()]);
        assert_eq!(
            testing::fields(e),
            [
                ("hw_identity".to_string(), vec![hardware; 32]),
                ("nitro_epoch".to_string(), epoch.to_le_bytes().to_vec()),
            ]
        );
    }
}

/// Vote §2: the trip to the root is funded only when the balance covers it beside the rent and the counts
/// themselves; otherwise the counts still go, with the same interval.
#[test]
fn the_idle_trip_is_funded_only_when_the_balance_covers_it_too() {
    let notice = OfferNotice {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 100,
        earned_to: 160,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &notice.model_name, 0);
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    let counts = rent + tee_market_api::BOOSTS_CREDIT_ROUTE;
    let trip = tee_market_api::BOOSTS_IDLE_FUNDING;
    for (balance, legacy_attached) in [(counts + trip, rent + trip), (counts + trip - 1, rent)] {
        let attached = if cfg!(feature = "provider-eligibility-prototype") {
            rent
        } else {
            legacy_attached
        };
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(book)),
            method::WALLET_OFFER_ON,
            notice.to_body(),
            NOW + 100,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(status(&out), 0);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one message")
        };
        assert_eq!(sent.destination, avm(k1::boosts(&shared(), &me())));
        assert_eq!(sent.method_id, method::BOOSTS_COUNTS);
        assert_eq!(sent.extra.len(), 1);
        assert_eq!(sent.extra[0].amount, attached);
        let expected = BoostsCounts {
            offers: 1,
            deals: 0,
            earned_from: 100,
            earned_to: 160,
            endpoint: [0x9d; 32],
            wallet_key: key(),
        };
        assert_eq!(sent.body, expected.to_body());
    }
}

/// Vote §3: the owner's proposal keeps its fields, gets the wallet's real key, and has behind them the SHELL that
/// the owner gave for it, without the rent that goes with the same message.
#[test]
fn a_proposal_goes_on_with_the_owners_fields_and_the_funding_behind_them() {
    let amount = tee_market_api::MIN_BALLOT + 5;
    let proposal = |key: [u8; 32], request: u64| {
        [
            &(ENDPOINT.len() as u32).to_le_bytes()[..],
            ENDPOINT,
            &[tee_market_api::ACTION_REMOVE, tee_market_api::CHOICE_YES],
            &key,
            &amount.to_le_bytes(),
            &request.to_le_bytes(),
        ]
        .concat()
    };
    let mut owner = send_args(
        k1::boosts(&shared(), &me()),
        method::BOOSTS_PROPOSE,
        common::abi_bytes(&proposal([0xee; 32], 9)),
    );
    owner.value[0].amount = 1_234_567;
    let out = send(&fresh(), Caller::External(key()), 1, &owner, NOW + 100);
    assert_eq!(status(&out), 0);
    let [sent] = &out.outbound_intents[..] else {
        panic!("one message")
    };
    assert_eq!(sent.destination, avm(k1::boosts(&shared(), &me())));
    assert_eq!(sent.method_id, method::BOOSTS_PROPOSE);
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    assert_eq!(sent.extra[0].amount, 1_234_567 + rent);
    let funded = [&proposal(key(), 0)[..], &1_234_567u128.to_le_bytes()].concat();
    assert_eq!(sent.body, common::abi_bytes(&funded));
}

#[test]
fn the_renewal_count_leaves_its_idle_funding_at_the_one_unit_boundary() {
    let notice = OfferNotice {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 100,
        earned_to: 160,
        endpoint: [0x9d; 32],
    };
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    let base = rent + tee_market_api::BOOSTS_CREDIT_ROUTE;
    let trip = tee_market_api::BOOSTS_IDLE_FUNDING;
    for (available, legacy_forwarded) in [(0, 0), (trip - 1, 0), (trip + 1, trip)] {
        let forwarded = if cfg!(feature = "provider-eligibility-prototype") {
            0
        } else {
            legacy_forwarded
        };
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(book())),
            method::WALLET_OFFER_ON,
            notice.to_body(),
            NOW + 100,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, base + available)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(out.status_code, 0);
        let [counts] = &out.outbound_intents[..] else {
            panic!("one notice")
        };
        assert_eq!(counts.destination, avm(k1::boosts(&shared(), &me())));
        assert_eq!(counts.method_id, method::BOOSTS_COUNTS);
        assert_eq!(counts.extra, common::shell(rent + forwarded));
        let body = BoostsCounts::from_body(&counts.body).unwrap();
        assert_eq!((body.earned_from, body.earned_to), (100, 160));
    }
}
