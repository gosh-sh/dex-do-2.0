//! NACKL §§4, 5 and Vote §§2, 3: what the Boosts asks of the root, with which code, and what it does while its
//! balance does not cover the request.
use super::*;

fn raw(s: &BoostsState) -> Vec<u8> {
    let mut raw = vec![ROLE_BOOSTS];
    s.encode(&mut raw);
    raw
}

/// NACKL §4: an epoch is claimed with the code that recorded it, also after an upgrade; one that two codes
/// recorded is claimed with the reserved code of 32 bytes `ff`.
#[test]
fn an_epoch_is_claimed_with_the_code_that_recorded_it() {
    let claimed = |s: &[u8]| {
        let (_, out) = get_reward(s, 3_000);
        let [claim] = &requests(&out)[..] else {
            panic!("one claim")
        };
        assert_eq!(claim.epoch, 0);
        claim.code
    };
    let (own, _) = deliver(&installed(0, 0), 1, 1, 10);
    assert_eq!(claimed(&own), [8; 32]);
    let mut older = state(&own);
    older.taps_code = [7; 32];
    let older = raw(&older);
    assert_eq!(claimed(&older), [7; 32]);
    let (mixed, _) = deliver(&older, 1, 1, 20);
    assert_eq!(claimed(&mixed), [0xff; 32]);
}

/// NACKL §4: a level that the root has not heard of is told by the next action that the balance covers, from the
/// level that the root counts.
#[test]
fn a_level_change_that_was_not_sent_goes_with_the_next_funded_action() {
    let mut fallen = state(&deliver(&fresh(), 1, 1, 10).0);
    fallen.root_level = Some(5);
    let s = raw(&fallen);
    let act = |balance| at(wallet(), method::BOOSTS_GET_REWARD, Vec::new(), 20, balance);
    let (waiting, out) = ok(&s, act(0));
    assert!(out.outbound_intents.is_empty());
    assert_eq!(state(&waiting).root_level, Some(5));
    let (told, out) = ok(&waiting, act(RICH));
    let [sent] = &sent(&out, method::ROOT_LEVEL_TRANSITION)[..] else {
        panic!("one transition")
    };
    let sent = tee_market_api::EpochLevelUpdate::from_body(&sent.body)
        .unwrap()
        .0;
    assert_eq!(
        (sent.join, sent.old_level, sent.new_level, sent.unlocked),
        (false, 5, 0, 0)
    );
    assert_eq!(state(&told).root_level, Some(0));
    assert!(ok(&told, act(RICH)).1.outbound_intents.is_empty());
}

/// NACKL §4: work and a finished epoch that the balance does not carry to the root are dropped with reason 3.
#[test]
fn what_the_balance_does_not_carry_is_dropped_with_reason_3() {
    let dropped = |out: &MessageOutput| {
        let found: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == "tee.boosts.dropped")
            .collect();
        assert_eq!(found.len(), 1);
        testing::fields(found[0])
    };
    let expected = |amount: u128, portions: u64, free: u128| {
        [
            ("amount".to_string(), amount.to_le_bytes().to_vec()),
            ("epoch".to_string(), 0u64.to_le_bytes().to_vec()),
            ("free_shell".to_string(), free.to_le_bytes().to_vec()),
            ("portions".to_string(), portions.to_le_bytes().to_vec()),
            ("reason".to_string(), 3u64.to_le_bytes().to_vec()),
        ]
    };
    let work = at(wallet(), method::BOOSTS_PAID, delivery_body(1, 6), 10, 0);
    assert_eq!(dropped(&ok(&installed(0, 0), work).1), expected(6, 1, 0));
    let (held, _) = deliver(&installed(0, 0), 1, 6, 10);
    let claim = |balance| {
        at(
            wallet(),
            method::BOOSTS_GET_REWARD,
            Vec::new(),
            3_000,
            balance,
        )
    };
    let route = tee_market_api::root_claim_funding(1, 1);
    let (after, out) = ok(&held, claim(route - 1));
    assert_eq!(dropped(&out), expected(6, 1, route - 1));
    assert!(requests(&out).is_empty() && state(&after).portions() == 0);
    assert_eq!(requests(&ok(&held, claim(route)).1).len(), 1);
}

/// Vote §2: counts that came without the money for the trip to the root still ask for the interval when the
/// Boosts' own balance covers it.
#[test]
fn the_boosts_pays_the_idle_trip_itself_when_it_can() {
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let cases = [
        (tee_market_api::BOOSTS_IDLE_FUNDING, 1),
        (tee_market_api::BOOSTS_IDLE_FUNDING - 1, 0),
    ];
    #[cfg(feature = "provider-eligibility-prototype")]
    let cases = [(0, 1), (tee_market_api::BOOSTS_IDLE_FUNDING - 1, 1)];
    for (balance, asked) in cases {
        let mut c = from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(1, 0, 100, 160),
            200,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        let out = call(&fresh(), c);
        assert_eq!(out.status_code, 0);
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            let sent = sent(&out, method::ROOT_IDLE);
            assert_eq!(sent.len(), asked);
            assert!(sent
                .iter()
                .all(|o| o.extra[0].amount == tee_market_api::ROOT_IDLE_REPLY_FUNDING));
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            assert!(sent(&out, method::ROOT_IDLE).is_empty());
            assert_eq!(
                state(&testing::state(&out)).balance,
                if asked == 1 { 60 } else { 0 }
            );
        }
        assert_eq!(state(&testing::state(&out)).offers, 1);
    }
}

/// Vote §3: the root gets the proposal with the fields that the wallet passed on and the number of the native
/// message as its request; the funding that stood behind them is SHELL, not a field.
#[test]
fn the_root_gets_the_proposal_with_its_original_fields() {
    let endpoint = b"https://provider.example/v1";
    let amount = tee_market_api::MIN_BALLOT;
    let proposal = |request: u64| {
        [
            &(endpoint.len() as u32).to_le_bytes()[..],
            endpoint,
            &[tee_market_api::ACTION_REMOVE, tee_market_api::CHOICE_YES],
            &KEY,
            &amount.to_le_bytes(),
            &request.to_le_bytes(),
        ]
        .concat()
    };
    let mut holding = state(&fresh());
    holding.wallet_key = Some(KEY);
    holding.locked = amount;
    #[cfg(feature = "provider-eligibility-prototype")]
    let (funding, root_fuel) = (
        tee_market_api::provider_funding::PROPOSE_ATTACHMENT,
        tee_market_api::provider_funding::PROPOSE_RECEIVER_FUEL,
    );
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let (funding, root_fuel) = (tee_market_api::BOOSTS_PROPOSE_ATTACHMENT, MINING_FUEL);
    assert_eq!(
        tee_market_api::PROPOSAL_CREATION_FEE,
        1000 * tee_market_api::FEE_UNIT
    );
    let funded = |funding: u128| {
        let body = [&proposal(0)[..], &funding.to_le_bytes()].concat();
        let mut c = from(
            wallet(),
            method::BOOSTS_PROPOSE,
            common::abi_bytes(&body),
            NOW,
        );
        c.value = vec![(SHELL_CURRENCY_ID, funding)];
        c.balance = vec![(NACKL_CURRENCY_ID, amount), (SHELL_CURRENCY_ID, funding)];
        c
    };
    let raw = raw(&holding);
    let refused = call(&raw, funded(funding - 1));
    assert_eq!(refused.status_code, status::NOT_COVERED);
    assert!(refused.state_update.is_none());
    assert!(refused.outbound_intents.is_empty() && refused.callback_intents.is_empty());
    let out = call(&raw, funded(funding));
    assert_eq!(out.status_code, 0);
    let [sent] = &out.outbound_intents[..] else {
        panic!("one message")
    };
    assert_eq!(
        (sent.destination, sent.method_id),
        (avm(root()), method::ROOT_PROPOSE)
    );
    assert_eq!(sent.fuel_fee_shells, root_fuel);
    let request = out.callback_intents[0].handler_method_id;
    assert_ne!(request, 0);
    assert_eq!(sent.body, common::abi_bytes(&proposal(request)));
    let value: Vec<_> = sent
        .extra
        .iter()
        .map(|c| (c.currency_id, c.amount))
        .collect();
    assert_eq!(
        value,
        [
            (NACKL_CURRENCY_ID, amount),
            (
                SHELL_CURRENCY_ID,
                tee_market_api::PROPOSAL_CREATION_ATTACHMENT
            )
        ]
    );
}
