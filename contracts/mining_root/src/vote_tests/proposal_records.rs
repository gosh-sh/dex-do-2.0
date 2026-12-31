//! Vote §§3, 5: what the Root publishes about a proposal, and what a result leaves alone.
use super::*;

/// Vote §3: `tee.mining_root.proposal` names the deployed vote contract and its exact terms.
#[test]
fn the_proposal_event_names_the_deployed_child_and_its_terms() {
    let admitted = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let admitted = ok(&admitted, decision(&admitted, 1, true, 5_500, CLOSE)).0;
    for (state, action, id, time) in [
        (fresh(), ACTION_ADMIT, 1, T0),
        (admitted, ACTION_REMOVE, 2, CLOSE + 9),
    ] {
        let (_, out) = ok(&state, propose(1, action, time));
        let child = out.outbound_intents[0].destination;
        let event = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::ROOT_PROPOSAL)
            .unwrap();
        assert_eq!(event.topics, [me().0.to_vec()]);
        assert_eq!(
            event.fields_binary,
            common::event_fields(&[
                ("action", EventValue::U64(action.into())),
                (
                    "closes_at",
                    EventValue::U64((u64::from(time)) + u64::from(VOTE_PERIOD_S))
                ),
                ("endpoint", EventValue::Data(endpoint(1))),
                ("id", EventValue::U64(id)),
                ("proposal", EventValue::Address(child)),
            ])
        );
    }
}

/// Vote §5, preserved state: an accepted removal changes the endpoint's window and nothing that
/// the Boosts earned: levels, recognized NACKL, epoch records and rewards stay byte for byte.
#[test]
fn an_accepted_removal_leaves_levels_custody_and_epoch_records_unchanged() {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    let mut state = st(&ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0);
    state.levels[3] = 4;
    state.levels[72] = 1;
    state.reward_configured = true;
    state.reward.reward_sum = 99;
    state.epoch_start = 6_000;
    state.taps.push(TapEpoch {
        epoch: 6_000,
        basic_reward: 7,
        taps: [3; MAMABOARD_LEVELS],
        coefficients: [5; MAMABOARD_VECTOR_SIZE],
    });
    let s = ok(&state.to_bytes(), propose(1, ACTION_REMOVE, CLOSE)).0;
    let before = st(&s);
    let (s, out) = ok(&s, decision(&s, 2, true, 6_100, CLOSE + VOTE_PERIOD_S));
    assert!(out.outbound_intents.is_empty(), "no message to any Boosts");
    let mut after = st(&s);
    assert!(!after.votes.eligible(&hash(1), 7_000));
    assert_ne!(after.votes, before.votes);
    after.votes = before.votes.clone();
    assert_eq!(after, before);
}

#[test]
fn only_the_funding_over_the_creation_fee_returns_to_the_wallet_after_routing() {
    for x in [0, 17, 1_000_000_000] {
        let mut call = propose(1, ACTION_ADMIT, T0);
        call.value[1].1 = tee_market_api::PROPOSAL_CREATION_ATTACHMENT
            + if x == 0 {
                0
            } else {
                x + tee_market_api::WALLET_SIMPLE_RECEIVE_ROUTE
            };
        let (s, out) = ok(&fresh(), call);
        assert_eq!(out.outbound_intents[0].destination, avm(proposal(&s, 1)));
        assert_eq!(out.outbound_intents.len(), 1 + usize::from(x > 0));
        if x > 0 {
            let back = &out.outbound_intents[1];
            assert_eq!(back.destination, avm(k1::wallet(&shared(), &[1; 32])));
            assert_eq!(back.method_id, method::RECEIVE);
            assert_eq!(
                back.fuel_fee_shells,
                tee_market_api::WALLET_SIMPLE_RECEIVE_FUEL
            );
            assert_eq!(back.extra.len(), 1);
            assert_eq!(
                (back.extra[0].currency_id, back.extra[0].amount),
                (SHELL_CURRENCY_ID, x)
            );
        }
    }
}
