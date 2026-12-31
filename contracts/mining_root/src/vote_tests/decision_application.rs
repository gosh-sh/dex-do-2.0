//! What the Root checks before it applies a proposal's result, and what it publishes.
use super::*;

/// Two open proposals: the admissions of endpoints 1 and 2.
fn two_open() -> Vec<u8> {
    let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
    ok(&s, propose(2, ACTION_ADMIT, T0)).0
}

/// The exact fields of the one published decision.
fn decided(out: &MessageOutput, accepted: u64, id: u64) {
    let [event] = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == event::ROOT_DECIDED)
        .collect::<Vec<_>>()[..]
    else {
        panic!("one decision: {out:?}")
    };
    assert_eq!(event.kind, EventKind::External);
    assert_eq!(event.topics, [me().0.to_vec()]);
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("accepted", EventValue::U64(accepted)),
            ("id", EventValue::U64(id)),
            ("no", EventValue::U128(1)),
            ("supply", EventValue::U128(10)),
            ("yes", EventValue::U128(7)),
        ])
    );
}

#[test]
fn a_result_with_another_id_or_any_altered_term_is_refused_and_consumes_nothing() {
    let s = two_open();
    let genuine = decision(&s, 1, true, 5_500, CLOSE);
    let original = MiningVoteDecision::from_body(&genuine.body).unwrap();
    let package = st(&s).vote_code.package_id;
    let altered = |change: &dyn Fn(&mut MiningVoteDecision)| {
        let mut result = original.clone();
        change(&mut result);
        assert_ne!(result, original);
        result
    };
    let results = [
        altered(&|r| r.id = 0),
        altered(&|r| r.id = 2),
        altered(&|r| r.id = 3),
        altered(&|r| r.id = u64::MAX),
        altered(&|r| r.terms.endpoint = endpoint(3)),
        altered(&|r| r.terms.action = ACTION_REMOVE),
        altered(&|r| r.terms.closes_at -= 1),
        altered(&|r| r.terms.closes_at += 1),
        altered(&|r| r.terms.ids.packages.boosts = [1; 32]),
        altered(&|r| r.terms.initial_ballot = None),
        altered(&|r| r.terms.initial_ballot.as_mut().unwrap().amount += 1),
        altered(&|r| r.terms.initial_ballot.as_mut().unwrap().request_id += 1),
        altered(&|r| r.terms.initial_ballot.as_mut().unwrap().choice = 2),
        altered(&|r| r.terms.initial_ballot.as_mut().unwrap().wallet_key = [2; 32]),
    ];
    for result in &results {
        // From the genuine proposal.
        let mut call = genuine.clone();
        call.body = result.to_body();
        refused(&s, call, status::UNAUTHORIZED);
    }
    // An id the Root never issued and terms of another market do not become valid when they come
    // from the address they themselves derive.
    for result in [&results[0], &results[2], &results[3], &results[8]] {
        let mut call = genuine.clone();
        call.from = Caller::Internal(avm(k1::mining_vote(
            &me(),
            &package,
            result.id,
            &result.terms,
        )));
        call.body = result.to_body();
        refused(&s, call, status::UNAUTHORIZED);
    }
    let mut unfunded = genuine.clone();
    unfunded.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE - 1)];
    refused(&s, unfunded, status::NOT_COVERED);

    // None of them used the proposal's own result.
    let mut exact = genuine;
    exact.value = vec![(SHELL_CURRENCY_ID, tee_market_api::ROOT_FEE)];
    let (s, out) = ok(&s, exact);
    decided(&out, 1, 1);
    let votes = st(&s).votes;
    let counters = votes.proposals().unwrap();
    assert_eq!(
        (counters.next_id, counters.open, votes.changes()),
        (2, 1, 1)
    );
}

#[test]
fn a_rejection_is_published_and_changes_only_the_open_count() {
    // One rejected admission and one rejected removal.
    let s = two_open();
    let (s, _) = ok(&s, decision(&s, 1, true, 5_500, CLOSE));
    let (s, _) = ok(&s, propose(1, ACTION_REMOVE, CLOSE));
    for (id, time) in [(2, CLOSE), (3, CLOSE + VOTE_PERIOD_S)] {
        let before = st(&s);
        // Still before the admission's first epoch, so no window gets a time witness either.
        let (after, out) = ok(&s, decision(&s, id, false, 5_600, time));
        decided(&out, 0, id);
        assert_eq!(out.event_intents.len(), 1, "no eligibility event");
        assert!(out.outbound_intents.is_empty());
        let after = st(&after);
        assert_eq!(after.votes.listed, before.votes.listed);
        assert_eq!(after.votes.changes(), before.votes.changes());
        let (before, after) = (
            before.votes.proposals().unwrap(),
            after.votes.proposals().unwrap(),
        );
        assert_eq!(
            (after.next_id, after.open),
            (before.next_id, before.open - 1)
        );
    }
}

/// The change takes effect in the epoch after the block of the application itself.
#[test]
fn an_application_at_the_last_or_the_first_block_of_an_epoch_takes_effect_in_the_next_one() {
    for (block, effective) in [(5_999, 6_000), (6_000, 7_000), (6_001, 7_000)] {
        let s = ok(&fresh(), propose(1, ACTION_ADMIT, T0)).0;
        // A later time of the proposal does not move the epoch.
        let (s, out) = ok(&s, decision(&s, 1, true, block, CLOSE + 100));
        let window = |out: &MessageOutput| {
            let event = out
                .event_intents
                .iter()
                .find(|e| e.event_name == event::ROOT_ELIGIBILITY)
                .unwrap();
            (
                testing::field(event, "admitted_epoch").unwrap(),
                testing::field(event, "removed_epoch").unwrap(),
            )
        };
        assert_eq!(window(&out), (effective.into(), u64::MAX.into()));
        let votes = st(&s).votes;
        assert!(!votes.eligible(&hash(1), effective - 1_000), "{block}");
        assert!(votes.eligible(&hash(1), effective), "{block}");

        let s = ok(&s, propose(1, ACTION_REMOVE, CLOSE + 100)).0;
        let end = CLOSE + 200 + VOTE_PERIOD_S;
        let (s, out) = ok(&s, decision(&s, 2, true, 10_000 + block, end));
        assert_eq!(
            window(&out),
            (effective.into(), (10_000 + effective).into())
        );
        let votes = st(&s).votes;
        assert!(votes.eligible(&hash(1), 9_000 + effective), "{block}");
        assert!(!votes.eligible(&hash(1), 10_000 + effective), "{block}");
    }
}

/// Vote section 5: every successful Root message witnesses the time of its own block, the final
/// transfer of a proposal's remaining funds included.
#[test]
fn the_final_transfer_of_a_proposal_witnesses_the_effective_epochs() {
    let mut state = st(&fresh());
    state.votes.boosts_codes.push(BoostsCode {
        code: IDLE_CODE,
        from_epoch: 0,
        from_time: T0,
    });
    let s = ok(&state.to_bytes(), propose(1, ACTION_ADMIT, T0)).0;
    let s = ok(&s, decision(&s, 1, true, 5_500, CLOSE)).0;
    let child = proposal(&s, 1);
    let transfer = |seq, time| {
        let mut c = at(
            child,
            method::ROOT_VOTE_FUNDS,
            common::abi_bytes(&[]),
            seq,
            time,
        );
        c.value = vec![(SHELL_CURRENCY_ID, 1)];
        c
    };
    let admitted_at = |s: &[u8]| st(s).votes.listed[0].admitted_at;
    let s = ok(&s, transfer(5_999, CLOSE + 50)).0;
    assert_eq!(admitted_at(&s), vote::PENDING, "before the epoch");
    let mut invalid = transfer(6_000, CLOSE + 60);
    invalid.body = common::abi_bytes(&[0]);
    refused(&s, invalid, status::MALFORMED);
    for x in [1, 101, 10_000_000] {
        let mut incoming = transfer(6_000, CLOSE + 65);
        incoming.value[0].1 = x;
        let mut foreign = incoming.clone();
        let Caller::Internal(sender) = incoming.from else {
            unreachable!()
        };
        foreign.from = Caller::Internal(avm(Address::new([0xab; 32], sender.account_id)));
        refused(&s, foreign, status::UNAUTHORIZED);
        let (stamped, out) = ok(&s, incoming);
        assert_eq!(admitted_at(&stamped), CLOSE + 65);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    }
    let s = ok(&s, transfer(6_000, CLOSE + 70)).0;
    assert_eq!(admitted_at(&s), CLOSE + 70);
    let s = ok(&s, transfer(6_001, CLOSE + 80)).0;
    assert_eq!(admitted_at(&s), CLOSE + 70, "only the first one");

    let s = ok(&s, propose(1, ACTION_REMOVE, CLOSE + 100)).0;
    let end = CLOSE + 100 + VOTE_PERIOD_S;
    let s = ok(&s, decision(&s, 2, true, 9_100, end)).0;
    let removed = |s: &[u8]| st(s).votes.listed[0].removed;
    assert_eq!(removed(&s), Some((10_000, end)));
    let s = ok(&s, transfer(9_999, end + 40)).0;
    let s = ok(&s, transfer(10_000, end + 50)).0;
    assert_eq!(removed(&s), Some((10_000, end + 40)), "the last one before");
    // The two transfers bound what an idle interval over the whole time earns.
    let idle = idle_call(
        10_001,
        end + 100,
        CLOSE,
        end + 90,
        IDLE_CODE,
        tee_market_api::ROOT_IDLE_REPLY_FUNDING,
    );
    assert_idle_clips(&ok(&s, idle).1, &[(CLOSE + 70, end + 40)]);
}
