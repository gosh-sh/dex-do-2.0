//! The portions of an epoch and the one reward request for them (`TEE_Boosts_NACKL.md` §5).
use super::*;

/// B §5: an epoch holds 1,024 portions. The next delivery is reported with reason 1 and leaves the
/// Boosts as it was.
#[test]
fn portion_1024_of_an_epoch_is_recorded_and_portion_1025_is_dropped() {
    let mut boosts = state(&installed(0, 0));
    boosts.epoch_start = 9_000;
    boosts.taps = vec![
        Work {
            level: 0,
            amount: 1,
            provider: PROVIDER,
        };
        1_023
    ];
    let raw = [&[ROLE_BOOSTS][..], &boosts.to_bytes()].concat();
    let (full, out) = deliver(&raw, 1, 5, 9_500);
    assert_eq!(sent(&out, method::ROOT_GET_TAP).len(), 1);
    assert_eq!(state(&full).taps.len(), 1_024);
    let (after, out) = deliver(&full, 2, 7, 9_501);
    assert_eq!(after, full);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::DROPPED]);
    assert_eq!(testing::field(&out.event_intents[0], "reason"), Some(1));
}

/// M §G6: a reward request carries 0.01 SHELL, which also pays for the answer, and nothing else.
#[test]
fn a_reward_request_carries_exactly_ten_million_units() {
    let (s, _) = deliver(&installed(0, 0), 1, 3, 1_100);
    let (_, out) = get_reward(&s, 3_000);
    let [request] = sent(&out, method::ROOT_TAP_REWARD)[..] else {
        panic!("one request: {out:?}")
    };
    let carried: Vec<_> = request
        .extra
        .iter()
        .map(|c| (c.currency_id, c.amount))
        .collect();
    assert_eq!(
        carried,
        [(SHELL_CURRENCY_ID, tee_market_api::ROOT_CREDIT_REPLY_FUNDING)]
    );
}

/// B §5 and MP-06: an epoch is requested once. The Boosts hears the same when the request is lost and
/// when the mint of its answer is lost, nothing, and asks for no second mint in any later epoch.
#[test]
fn a_request_or_a_mint_lost_in_delivery_is_not_asked_for_again() {
    let mut root_state = fresh_root();
    root_state.reward.reward_adjustment = 1_000_000;
    root_state.reward.calc_reward_num = 1;
    root_state.levels[0] = 1;
    let mut root_state = root_state.to_bytes();
    let mut minted = Vec::new();
    // The root takes every message of the Boosts, and all of its answers are lost.
    let mut taken_by_root = |out: &MessageOutput, seq| {
        for message in &out.outbound_intents {
            let from = Caller::Internal(avm(me()));
            let body = message.body.clone();
            let mut c = Call::new(message.destination, from, message.method_id, body, NOW);
            c.seq_no = seq;
            c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
            let raw = testing::raw_input(&root_state, &paying(c, &message.extra));
            let (out, mint) = <mining_root::MiningRoot as MintContract>::process_mint_message(
                decode_message_input(&raw).unwrap(),
            );
            root_state = testing::applied(&root_state, &out);
            minted.extend(mint.iter().map(|c| c.amount));
        }
    };
    let (s, out) = deliver(&installed(0, 0), 1, 70, 1_100);
    taken_by_root(&out, 1_100);
    let (mut s, out) = get_reward(&s, 3_000);
    assert_eq!(requests(&out).len(), 1);
    taken_by_root(&out, 3_000);
    for seq in [3_001, 4_000, 5_000, 6_999, 9_000] {
        let (next, out) = get_reward(&s, seq);
        assert!(out.outbound_intents.is_empty());
        taken_by_root(&out, seq);
        s = next;
    }
    assert_eq!(minted, [330_000_000]);
    assert_eq!((state(&s).locked, state(&s).portions()), (0, 0));
}

#[test]
fn the_last_free_portion_and_both_refusals_leave_the_previous_epoch_claimable() {
    let (parent, _) = deliver(&installed(0, 0), 1, 19, 8100);
    let (live, _) = deliver(&parent, 2, 1, 9100);
    let mut snapshot = state(&live);
    snapshot.taps.resize(1023, snapshot.taps[0]);
    let raw = [&[ROLE_BOOSTS][..], &snapshot.to_bytes()].concat();
    let (full, _) = deliver(&raw, 3, 23, 9200);
    assert_eq!(full.len() - raw.len(), 49);
    for (before, balance, reason) in [(&full, RICH, 1), (&raw, 0, 3)] {
        let refused = call(
            before,
            at(
                wallet(),
                method::BOOSTS_PAID,
                delivery_body(4, 29),
                9300,
                balance,
            ),
        );
        assert_eq!(testing::applied(before, &refused), *before);
        assert!(refused.outbound_intents.is_empty() && refused.callback_intents.is_empty());
        let [drop] = &refused.event_intents[..] else {
            panic!()
        };
        assert_eq!(testing::field(drop, "reason"), Some(reason));
        let (_, reply) = get_reward(before, 10_000);
        let claims = requests(&reply);
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].epoch, 8000);
        assert_eq!(claims[0].portions[0].amount, 19);
    }
}
